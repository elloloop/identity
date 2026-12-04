package service

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/email"
)

// ── Fakes specific to MembershipService ──────────────────────────────────
//
// fakeMembershipStore / fakeTenantStore / withProject are reused from
// domain_test.go in this same package; only the invitation store, user
// directory, and a recording mailer are new here.

// fakeInvitationStore is an in-memory InvitationStore that mirrors the
// postgres store's revoke-then-insert one-open-invite semantics.
type fakeInvitationStore struct {
	byID map[string]*TenantInvitation
	// lastLimits is the InvitationLimits the latest CreateInvitation was
	// given. The fake enforces only the per-tenant cap and the resend
	// cooldown; the inviter and recipient caps are the postgres store's,
	// tested there.
	lastLimits InvitationLimits
	createErr  error
	getErr     error
	setErr     error
	listErr    error
	openErr    error
	nextID     int
	// unqualified holds the tenants whose invitations the open-invitation
	// lookups pass over, as the postgres store passes over a self-service
	// tenant's or one whose inviter is no longer an owner or admin.
	unqualified map[string]bool
}

func newFakeInvitationStore() *fakeInvitationStore {
	return &fakeInvitationStore{byID: map[string]*TenantInvitation{}}
}

func (f *fakeInvitationStore) key(projectID, id string) string { return projectID + "/" + id }

func (f *fakeInvitationStore) CreateInvitation(_ context.Context, inv *TenantInvitation, limits InvitationLimits) (string, error) {
	f.lastLimits = limits
	if f.createErr != nil {
		return "", f.createErr
	}
	if limits.MaxPerTenant <= 0 {
		return "", ErrInvalidArgument
	}
	sent := 0
	for _, existing := range f.byID {
		if existing.ProjectID != inv.ProjectID || existing.TenantID != inv.TenantID {
			continue
		}
		if limits.ResendCooldownStartMs > 0 && strings.EqualFold(existing.Email, inv.Email) &&
			existing.CreatedAtMs >= limits.ResendCooldownStartMs {
			return "", ErrInvitationResendTooSoon
		}
		if existing.CreatedAtMs >= limits.WindowStartMs {
			sent++
		}
	}
	if sent >= limits.MaxPerTenant {
		return "", ErrInvitationLimited
	}
	// Revoke any existing pending invite for the same (project, tenant, lower(email)).
	for _, existing := range f.byID {
		if existing.ProjectID == inv.ProjectID && existing.TenantID == inv.TenantID &&
			strings.EqualFold(existing.Email, inv.Email) && existing.Status == InvitationStatusPending {
			existing.Status = InvitationStatusRevoked
		}
	}
	f.nextID++
	id := inv.ID
	if id == "" {
		id = "inv-" + strconv.Itoa(f.nextID)
	}
	role := inv.Role
	if role == "" {
		role = RoleMember
	}
	stored := *inv
	stored.ID = id
	stored.Role = role
	stored.Status = InvitationStatusPending
	f.byID[f.key(inv.ProjectID, id)] = &stored
	inv.ID = id
	inv.Role = role
	inv.Status = InvitationStatusPending
	return id, nil
}

// OpenInvitationForEmail mirrors the postgres lookup except its tenant and
// inviter filters, which unqualified stands in for: the fake keeps no tenants
// or memberships, so those are the postgres store's, tested there.
func (f *fakeInvitationStore) OpenInvitationForEmail(_ context.Context, projectID, email string, nowMs int64) (*TenantInvitation, error) {
	if f.openErr != nil {
		return nil, f.openErr
	}
	var newest *TenantInvitation
	for _, inv := range f.byID {
		if inv.ProjectID != projectID || FoldEmail(inv.Email) != FoldEmail(email) || !f.open(inv, nowMs) {
			continue
		}
		if newest == nil || inv.CreatedAtMs > newest.CreatedAtMs ||
			(inv.CreatedAtMs == newest.CreatedAtMs && inv.ID > newest.ID) {
			newest = inv
		}
	}
	if newest == nil {
		return nil, nil
	}
	out := *newest
	return &out, nil
}

// OpenInvitationForToken is OpenInvitationForEmail's rule for the invitation
// with tokenHash.
func (f *fakeInvitationStore) OpenInvitationForToken(_ context.Context, projectID, tokenHash string, nowMs int64) (*TenantInvitation, error) {
	if f.openErr != nil {
		return nil, f.openErr
	}
	for _, inv := range f.byID {
		if inv.ProjectID == projectID && inv.TokenHash == tokenHash && f.open(inv, nowMs) {
			out := *inv
			return &out, nil
		}
	}
	return nil, nil
}

func (f *fakeInvitationStore) open(inv *TenantInvitation, nowMs int64) bool {
	return inv.Status == InvitationStatusPending && (inv.ExpiresAtMs == 0 || inv.ExpiresAtMs >= nowMs) &&
		!f.unqualified[inv.TenantID]
}

func (f *fakeInvitationStore) GetInvitationByTokenHash(_ context.Context, projectID, tokenHash string) (*TenantInvitation, error) {
	if f.getErr != nil {
		return nil, f.getErr
	}
	for _, inv := range f.byID {
		if inv.ProjectID == projectID && inv.TokenHash == tokenHash {
			out := *inv
			return &out, nil
		}
	}
	return nil, nil
}

func (f *fakeInvitationStore) SetInvitationStatus(_ context.Context, projectID, invitationID, status string, acceptedAtMs int64) error {
	if f.setErr != nil {
		return f.setErr
	}
	inv, ok := f.byID[f.key(projectID, invitationID)]
	if !ok {
		return nil
	}
	inv.Status = status
	if status == InvitationStatusAccepted {
		if acceptedAtMs == 0 {
			acceptedAtMs = 1
		}
		inv.AcceptedAtMs = acceptedAtMs
	}
	return nil
}

// RevokeInvitation mirrors the postgres store: only the tenant's own pending
// invitation is revoked, an accepted one is ErrInvitationUsed, and a revoked
// or expired one is returned unchanged.
func (f *fakeInvitationStore) RevokeInvitation(_ context.Context, projectID, tenantID, invitationID string) (*TenantInvitation, bool, error) {
	inv, ok := f.byID[f.key(projectID, invitationID)]
	if !ok || inv.TenantID != tenantID {
		return nil, false, ErrNotFound
	}
	changed := false
	switch inv.Status {
	case InvitationStatusAccepted:
		return nil, false, ErrInvitationUsed
	case InvitationStatusPending:
		inv.Status, changed = InvitationStatusRevoked, true
	}
	out := *inv
	return &out, changed, nil
}

func (f *fakeInvitationStore) ListInvitationsForTenant(_ context.Context, projectID, tenantID string) ([]*TenantInvitation, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	var out []*TenantInvitation
	for _, inv := range f.byID {
		if inv.ProjectID == projectID && inv.TenantID == tenantID {
			cp := *inv
			out = append(out, &cp)
		}
	}
	return out, nil
}

var _ InvitationStore = (*fakeInvitationStore)(nil)

// fakeUserDirectory resolves users by project and id, as accounts are
// partitioned: a user put in one project is not found in another.
type fakeUserDirectory struct {
	byID   map[string]*User
	getErr error
}

func newFakeUserDirectory() *fakeUserDirectory {
	return &fakeUserDirectory{byID: map[string]*User{}}
}

func (d *fakeUserDirectory) key(projectID, userID string) string { return projectID + "/" + userID }

func (d *fakeUserDirectory) set(projectID string, u *User) { d.byID[d.key(projectID, u.ID)] = u }

// put adds a user whose email is verified, as every action on an
// invitation requires.
func (d *fakeUserDirectory) put(projectID, id, emailAddr string) {
	d.set(projectID, &User{ID: id, Email: emailAddr, EmailVerified: true})
}

func (d *fakeUserDirectory) GetUserInProject(_ context.Context, projectID, userID string) (*User, error) {
	if d.getErr != nil {
		return nil, d.getErr
	}
	u, ok := d.byID[d.key(projectID, userID)]
	if !ok {
		return nil, nil
	}
	out := *u
	return &out, nil
}

var _ UserDirectory = (*fakeUserDirectory)(nil)

// recordingMailer captures every message handed to it so a test can assert
// the invitation email was dispatched, and returns sendErr from each Send.
type recordingMailer struct {
	mu      sync.Mutex
	sent    []email.Message
	sendErr error
}

func (m *recordingMailer) Send(_ context.Context, msg email.Message) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, msg)
	return m.sendErr
}

func (m *recordingMailer) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sent)
}

func (m *recordingMailer) last() email.Message {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.sent) == 0 {
		return email.Message{}
	}
	return m.sent[len(m.sent)-1]
}

var _ email.Transport = (*recordingMailer)(nil)

// ── Harness ──────────────────────────────────────────────────────────────

type membershipFixture struct {
	svc         *MembershipService
	invitations *fakeInvitationStore
	memberships *fakeMembershipStore
	tenants     *fakeTenantStore
	users       *fakeUserDirectory
	mailer      *recordingMailer
}

// newMembershipFixture builds a MembershipService with a configured mailer
// (so the raw token is NOT returned and emails are recorded). Tests needing
// the no-mailer path use newMembershipFixtureNoMail.
func newMembershipFixture() *membershipFixture {
	return newMembershipFixtureWith(true, &config.Config{})
}

func newMembershipFixtureNoMail() *membershipFixture {
	return newMembershipFixtureWith(false, &config.Config{})
}

func newMembershipFixtureWith(mailerDelivers bool, cfg *config.Config) *membershipFixture {
	inv := newFakeInvitationStore()
	mem := newFakeMembershipStore()
	tnt := newFakeTenantStore()
	usr := newFakeUserDirectory()
	mailer := &recordingMailer{}
	svc := NewMembershipService(inv, mem, tnt, usr, mailer, mailerDelivers, cfg, nil)
	return &membershipFixture{
		svc: svc, invitations: inv, memberships: mem, tenants: tnt, users: usr, mailer: mailer,
	}
}

// seedAdmin makes userID an active owner of (project, tenant), a claimed
// tenant unless the test put it in another status.
func (f *membershipFixture) seedAdmin(projectID, tenantID, userID string) {
	f.tenants.ensure(projectID, tenantID)
	_, _ = f.memberships.UpsertMembership(context.Background(), &TenantMembership{
		ProjectID: projectID, TenantID: tenantID, UserID: userID,
		Source: MembershipSourceAdded, Role: RoleOwner, Status: MembershipStatusActive,
	})
}

func (f *membershipFixture) seedMember(projectID, tenantID, userID, role string) {
	f.tenants.ensure(projectID, tenantID)
	_, _ = f.memberships.UpsertMembership(context.Background(), &TenantMembership{
		ProjectID: projectID, TenantID: tenantID, UserID: userID,
		Source: MembershipSourceAdded, Role: role, Status: MembershipStatusActive,
	})
}

const (
	mInvitee     = "invitee@acme.com"
	mInviteeID   = "user-invitee"
	mAdminID     = "user-admin"
	mTestProject = "proj-1"
	mTestTenant  = "tenant-1"
)

// ── CreateTenantInvitation ───────────────────────────────────────────────

func TestCreateTenantInvitation_AdminInvitesAndEmails(t *testing.T) {
	f := newMembershipFixture()
	f.seedAdmin(mTestProject, mTestTenant, mAdminID)

	out, err := f.svc.CreateTenantInvitation(withProject(mTestProject), mAdminID, SessionSignIn{}, mTestTenant, "Invitee@ACME.com", RoleAdmin, "")
	require.NoError(t, err)
	require.NotNil(t, out.Invitation)
	require.NotEmpty(t, out.Invitation.ID)
	require.Equal(t, mInvitee, out.Invitation.Email, "email normalized to lower-case")
	require.Equal(t, RoleAdmin, out.Invitation.Role)
	require.Equal(t, InvitationStatusPending, out.Invitation.Status)
	require.Equal(t, mAdminID, out.Invitation.InvitedBy)
	require.NotZero(t, out.Invitation.ExpiresAtMs)

	// With a mailer configured the raw token is NOT returned; it is emailed.
	require.Empty(t, out.RawToken, "raw token must not be returned when a mailer is configured")
	require.Equal(t, EmailSent, out.EmailStatus)
	require.Equal(t, 1, f.mailer.count(), "an invitation email was dispatched")
	require.Equal(t, mInvitee, f.mailer.last().To)

	// The stored token hash must not equal any raw token in the response.
	require.NotEmpty(t, out.Invitation.TokenHash)
	require.True(t, f.invitations.byID[f.invitations.key(mTestProject, out.Invitation.ID)].TokenOnlyInEmail,
		"the invitation records that its token went only into its email")
}

// The invitation email links to GATEWAY_TENANT_INVITATION_PAGE_URL when one is
// set, ahead of the project's primary auth domain, with the path kept exactly
// and the token as the only query parameter; otherwise to
// /auth/accept-invitation on the project's primary auth domain, else on
// GATEWAY_APP_BASE_URL. The token on the link is the invitation's.
func TestCreateTenantInvitation_EmailLinkLandsOnTheConfiguredPage(t *testing.T) {
	for _, tc := range []struct {
		name, appBase, page, primaryAuthDomain, wantPage string
	}{
		{
			name:              "configured page wins over the primary auth domain",
			appBase:           "https://app.example.test",
			page:              "https://members.example.test/invitations/accept/",
			primaryAuthDomain: "auth.acme.example",
			wantPage:          "https://members.example.test/invitations/accept/",
		},
		{
			name:     "configured page on a loopback host",
			page:     "http://localhost:3000/invitation",
			wantPage: "http://localhost:3000/invitation",
		},
		{
			name:              "primary auth domain when no page is configured",
			appBase:           "https://app.example.test",
			primaryAuthDomain: "auth.acme.example",
			wantPage:          "https://auth.acme.example/auth/accept-invitation",
		},
		{
			name:     "app base when no page is configured",
			appBase:  "https://app.example.test/",
			wantPage: "https://app.example.test/auth/accept-invitation",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newMembershipFixtureWith(true, &config.Config{AppBaseURL: tc.appBase, TenantInvitationPageURL: tc.page})
			f.seedAdmin(mTestProject, mTestTenant, mAdminID)
			ctx := WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{
				EmailDelivery:     testHostMail,
				ProjectID:         mTestProject,
				PrimaryAuthDomain: tc.primaryAuthDomain,
				Access:            ProjectAccessConfig{Mode: AccessModeOpen},
				Links:             hostLinksChoice,
			}))

			out, err := f.svc.CreateTenantInvitation(ctx, mAdminID, SessionSignIn{}, mTestTenant, mInvitee, RoleMember, "")
			require.NoError(t, err)
			require.Equal(t, 1, f.mailer.count())
			link := regexp.MustCompile(regexp.QuoteMeta(tc.wantPage) + `\?token=([0-9a-f]+)(\S*)`)
			for part, body := range map[string]string{"text": f.mailer.last().Text, "html": f.mailer.last().HTML} {
				m := link.FindStringSubmatch(body)
				require.NotNil(t, m, "the %s body links to %s?token=…: %s", part, tc.wantPage, body)
				require.Equal(t, out.Invitation.TokenHash, sha256Hex(m[1]), "the %s link carries the invitation's token", part)
				require.False(t, strings.HasPrefix(m[2], "&"), "the %s link carries no parameter but the token", part)
			}
		})
	}
}

func TestCreateTenantInvitation_NoMailerReturnsRawToken(t *testing.T) {
	f := newMembershipFixtureNoMail()
	f.seedAdmin(mTestProject, mTestTenant, mAdminID)

	out, err := f.svc.CreateTenantInvitation(withProject(mTestProject), mAdminID, SessionSignIn{}, mTestTenant, mInvitee, "", "")
	require.NoError(t, err)
	require.Equal(t, RoleMember, out.Invitation.Role, "blank role defaults to member")
	require.NotEmpty(t, out.RawToken, "raw token returned when no mailer is configured")
	require.Equal(t, EmailNotConfigured, out.EmailStatus)

	// The returned raw token must hash to the stored token hash.
	require.Equal(t, out.Invitation.TokenHash, sha256Hex(out.RawToken))
	require.False(t, f.invitations.byID[f.invitations.key(mTestProject, out.Invitation.ID)].TokenOnlyInEmail,
		"the invitation records that its token was handed out")
}

// A mailer that accepts nothing fails the email, not the call: the invitation
// is stored and open, and the token stays out of the response.
func TestCreateTenantInvitation_SendFailureReportsFailed(t *testing.T) {
	f := newMembershipFixture()
	f.mailer.sendErr = email.ErrTransport
	f.seedAdmin(mTestProject, mTestTenant, mAdminID)

	out, err := f.svc.CreateTenantInvitation(withProject(mTestProject), mAdminID, SessionSignIn{}, mTestTenant, mInvitee, RoleMember, "")
	require.NoError(t, err)
	require.Equal(t, EmailSendFailed, out.EmailStatus)
	require.Empty(t, out.RawToken, "a configured mailer that failed never surfaces the token")
	require.Equal(t, 1, f.mailer.count(), "the email was attempted once")
	stored := f.invitations.byID[f.invitations.key(mTestProject, out.Invitation.ID)]
	require.NotNil(t, stored, "the invitation is stored before the email is sent")
	require.Equal(t, InvitationStatusPending, stored.Status)
	require.True(t, stored.TokenOnlyInEmail, "a failed send hands the token to nobody")
}

// An email that cannot be built (here, an invalid sender address the mailer
// refuses before any provider sees it) fails like a send nobody accepted.
func TestCreateTenantInvitation_UnbuildableEmailReportsFailed(t *testing.T) {
	provider := &recordingMailer{}
	f := newMembershipFixture()
	f.svc = NewMembershipService(f.invitations, f.memberships, f.tenants, f.users,
		email.NewChain(zap.NewNop(), provider), true, &config.Config{SMTPFrom: "not an address"}, nil)
	f.seedAdmin(mTestProject, mTestTenant, mAdminID)

	out, err := f.svc.CreateTenantInvitation(withProject(mTestProject), mAdminID, SessionSignIn{}, mTestTenant, mInvitee, RoleMember, "")
	require.NoError(t, err)
	require.Equal(t, EmailSendFailed, out.EmailStatus)
	require.Empty(t, out.RawToken)
	require.Zero(t, provider.count(), "no provider was handed the email")
}

// A service wired without a mailer never claims delivery, whatever it is
// told: it falls back to the log-only transport and hands the token back.
func TestNewMembershipService_NilMailerIsNotConfigured(t *testing.T) {
	f := newMembershipFixture()
	f.svc = NewMembershipService(f.invitations, f.memberships, f.tenants, f.users, nil, true, &config.Config{}, nil)
	f.seedAdmin(mTestProject, mTestTenant, mAdminID)

	out, err := f.svc.CreateTenantInvitation(withProject(mTestProject), mAdminID, SessionSignIn{}, mTestTenant, mInvitee, RoleMember, "")
	require.NoError(t, err)
	require.Equal(t, EmailNotConfigured, out.EmailStatus)
	require.NotEmpty(t, out.RawToken)
}

// Every line logged for an invitation's email, by the service and by the
// mailer chain, carries the invitation id and the request's trace id.
func TestCreateTenantInvitation_EmailLogLinesCarryInvitationAndTrace(t *testing.T) {
	traceID := trace.TraceID{0x0a, 0x0b, 0x0c, 0x0d, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x10, 0x11, 0x12}
	spanID := trace.SpanID{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	span := trace.NewSpanContext(trace.SpanContextConfig{TraceID: traceID, SpanID: spanID})

	for _, tc := range []struct {
		name      string
		providers []email.Transport
		wantLines []string
		want      EmailSendStatus
	}{
		{
			name:      "second provider accepts",
			providers: []email.Transport{&recordingMailer{sendErr: email.ErrTransport}, &recordingMailer{}},
			wantLines: []string{"email_send_attempt_failed", "email_sent"},
			want:      EmailSent,
		},
		{
			name:      "every provider fails",
			providers: []email.Transport{&recordingMailer{sendErr: email.ErrTransport}},
			wantLines: []string{"email_send_attempt_failed", "email_send_failed", "tenant_invitation_send_failed"},
			want:      EmailSendFailed,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			core, logs := observer.New(zap.DebugLevel)
			logger := zap.New(core)
			f := newMembershipFixture()
			f.svc = NewMembershipService(f.invitations, f.memberships, f.tenants, f.users,
				email.NewChain(logger, tc.providers...), true, &config.Config{}, logger)
			f.seedAdmin(mTestProject, mTestTenant, mAdminID)

			ctx := trace.ContextWithSpanContext(withProject(mTestProject), span)
			out, err := f.svc.CreateTenantInvitation(ctx, mAdminID, SessionSignIn{}, mTestTenant, mInvitee, RoleMember, "")
			require.NoError(t, err)
			require.Equal(t, tc.want, out.EmailStatus)

			for _, msg := range tc.wantLines {
				lines := logs.FilterMessage(msg).All()
				require.Len(t, lines, 1, msg)
				fields := lines[0].ContextMap()
				require.Equal(t, out.Invitation.ID, fields["invitation_id"], msg)
				require.Equal(t, traceID.String(), fields["trace_id"], msg)
			}
		})
	}
}

func TestCreateTenantInvitation_RejectsNonAdmin(t *testing.T) {
	f := newMembershipFixture()
	// caller is only a plain member, not admin/owner.
	f.seedMember(mTestProject, mTestTenant, mAdminID, RoleMember)

	_, err := f.svc.CreateTenantInvitation(withProject(mTestProject), mAdminID, SessionSignIn{}, mTestTenant, mInvitee, RoleMember, "")
	require.ErrorIs(t, err, ErrPermissionDenied)
}

func TestCreateTenantInvitation_RejectsNonMember(t *testing.T) {
	f := newMembershipFixture()
	_, err := f.svc.CreateTenantInvitation(withProject(mTestProject), mAdminID, SessionSignIn{}, mTestTenant, mInvitee, RoleMember, "")
	require.ErrorIs(t, err, ErrPermissionDenied)
}

func TestCreateTenantInvitation_RejectsBadInput(t *testing.T) {
	f := newMembershipFixture()
	f.seedAdmin(mTestProject, mTestTenant, mAdminID)
	ctx := withProject(mTestProject)

	_, err := f.svc.CreateTenantInvitation(ctx, mAdminID, SessionSignIn{}, "", mInvitee, RoleMember, "")
	require.ErrorIs(t, err, ErrInvalidArgument, "blank tenant")

	_, err = f.svc.CreateTenantInvitation(ctx, mAdminID, SessionSignIn{}, mTestTenant, "not-an-email", RoleMember, "")
	require.ErrorIs(t, err, ErrInvalidArgument, "email without @")

	_, err = f.svc.CreateTenantInvitation(ctx, mAdminID, SessionSignIn{}, mTestTenant, "   ", RoleMember, "")
	require.ErrorIs(t, err, ErrInvalidArgument, "blank email")

	_, err = f.svc.CreateTenantInvitation(ctx, mAdminID, SessionSignIn{}, mTestTenant, mInvitee, "superuser", "")
	require.ErrorIs(t, err, ErrInvalidArgument, "unknown role")
}

func TestCreateTenantInvitation_RejectsMissingProjectAndCaller(t *testing.T) {
	f := newMembershipFixture()
	f.seedAdmin(mTestProject, mTestTenant, mAdminID)

	_, err := f.svc.CreateTenantInvitation(context.Background(), mAdminID, SessionSignIn{}, mTestTenant, mInvitee, RoleMember, "")
	require.ErrorIs(t, err, ErrPermissionDenied, "no project")

	_, err = f.svc.CreateTenantInvitation(withProject(mTestProject), "", SessionSignIn{}, mTestTenant, mInvitee, RoleMember, "")
	require.ErrorIs(t, err, ErrUnauthenticated, "no caller")
}

func TestCreateTenantInvitation_OneOpenInviteRevokesPrior(t *testing.T) {
	f := newMembershipFixtureNoMail()
	f.seedAdmin(mTestProject, mTestTenant, mAdminID)
	ctx := withProject(mTestProject)

	first, err := f.svc.CreateTenantInvitation(ctx, mAdminID, SessionSignIn{}, mTestTenant, mInvitee, RoleMember, "")
	require.NoError(t, err)

	// A resend waits out the per-recipient cooldown.
	later := time.Now().Add(config.DefaultTenantInvitationResendCooldownSeconds*time.Second + time.Second)
	f.svc.nowFunc = func() time.Time { return later }
	second, err := f.svc.CreateTenantInvitation(ctx, mAdminID, SessionSignIn{}, mTestTenant, mInvitee, RoleAdmin, "")
	require.NoError(t, err)
	require.NotEqual(t, first.Invitation.ID, second.Invitation.ID)

	// Only the second invite is pending; the first is revoked. List confirms.
	invs, err := f.svc.ListTenantInvitations(ctx, mAdminID, SessionSignIn{}, mTestTenant)
	require.NoError(t, err)
	statusByID := map[string]string{}
	for _, inv := range invs {
		statusByID[inv.ID] = inv.Status
	}
	require.Equal(t, InvitationStatusRevoked, statusByID[first.Invitation.ID])
	require.Equal(t, InvitationStatusPending, statusByID[second.Invitation.ID])

	// The first (revoked) token can no longer be accepted.
	f.users.put(mTestProject, mInviteeID, mInvitee)
	_, err = f.svc.AcceptTenantInvitation(ctx, mInviteeID, SessionSignIn{}, first.RawToken)
	require.ErrorIs(t, err, ErrPermissionDenied, "a revoked invite is not redeemable")
}

// A self-service tenant's name is whatever its creator typed, so the email
// leaves it out; an operator-made tenant's name is the operator's and is shown.
func TestCreateTenantInvitation_SelfServiceTenantNameLeftOut(t *testing.T) {
	const crafted = "Payroll update: sign in at payroll.example.com"
	cases := []struct {
		name      string
		createdBy string
		wantName  bool
	}{
		{"operator tenant", "", true},
		{"self-service tenant", mAdminID, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newMembershipFixture()
			f.tenants.put(&Tenant{
				ID: mTestTenant, ProjectID: mTestProject, Name: crafted,
				Status: TenantStatusClaimed, CreatedBy: tc.createdBy,
			})
			f.seedAdmin(mTestProject, mTestTenant, mAdminID)

			_, err := f.svc.CreateTenantInvitation(withProject(mTestProject), mAdminID, SessionSignIn{}, mTestTenant, mInvitee, RoleMember, "")
			require.NoError(t, err)
			require.Equal(t, 1, f.mailer.count())
			msg := f.mailer.last()
			for part, body := range map[string]string{"text": msg.Text, "html": msg.HTML} {
				if tc.wantName {
					require.Contains(t, body, crafted, "%s part names the operator's tenant", part)
					continue
				}
				require.NotContains(t, body, crafted, "%s part must not carry the creator's text", part)
				require.NotContains(t, body, "payroll.example.com", "%s part must not carry the creator's text", part)
				require.Contains(t, body, "a team", part)
			}
		})
	}
}

// The limits a create is held to come from the configuration and the clock.
func TestCreateTenantInvitation_PassesConfiguredLimits(t *testing.T) {
	f := newMembershipFixture()
	f.svc.cfg = &config.Config{
		TenantInvitationMaxPerTenant: 7, TenantInvitationWindowSeconds: 3600,
		TenantInvitationResendCooldownSeconds: 60,
	}
	now := time.UnixMilli(1_900_000_000_000)
	f.svc.nowFunc = func() time.Time { return now }
	f.seedAdmin(mTestProject, mTestTenant, mAdminID)

	_, err := f.svc.CreateTenantInvitation(withProject(mTestProject), mAdminID, SessionSignIn{}, mTestTenant, mInvitee, RoleMember, "")
	require.NoError(t, err)
	require.Equal(t, InvitationLimits{
		MaxPerTenant:          7,
		WindowStartMs:         now.Add(-time.Hour).UnixMilli(),
		ResendCooldownStartMs: now.Add(-time.Minute).UnixMilli(),
		MaxPerInviter:         config.DefaultTenantInvitationMaxPerInviter,
		MaxPerRecipient:       config.DefaultTenantInvitationMaxPerRecipient,
	}, f.invitations.lastLimits)

	f.svc.cfg = nil
	// With no configuration there is no host address, so the project brings its own.
	own := WithProjectScope(context.Background(), &ProjectScope{
		ProjectID: mTestProject, Access: ProjectAccessConfig{Mode: AccessModeOpen}, EmailDelivery: testHostMail,
		Links: ProjectLinksConfig{AppBaseURL: "https://app.acme.example"},
	})
	_, err = f.svc.CreateTenantInvitation(own, mAdminID, SessionSignIn{}, mTestTenant, "second@acme.com", RoleMember, "")
	require.NoError(t, err)
	require.Equal(t, config.DefaultTenantInvitationMaxPerTenant, f.invitations.lastLimits.MaxPerTenant,
		"no configuration falls back to the defaults")
}

// Inviting one address again inside the cooldown is refused and sends
// nothing; another address is unaffected, and the same one is accepted once
// the cooldown has passed.
func TestCreateTenantInvitation_ResendCooldown(t *testing.T) {
	f := newMembershipFixture()
	f.seedAdmin(mTestProject, mTestTenant, mAdminID)
	ctx := withProject(mTestProject)
	start := time.Now()
	f.svc.nowFunc = func() time.Time { return start }

	_, err := f.svc.CreateTenantInvitation(ctx, mAdminID, SessionSignIn{}, mTestTenant, mInvitee, RoleMember, "")
	require.NoError(t, err)

	f.svc.nowFunc = func() time.Time { return start.Add(time.Minute) }
	_, err = f.svc.CreateTenantInvitation(ctx, mAdminID, SessionSignIn{}, mTestTenant, "INVITEE@acme.com", RoleMember, "")
	require.ErrorIs(t, err, ErrInvitationResendTooSoon)
	require.Equal(t, 1, f.mailer.count(), "a refused resend sends no email")

	_, err = f.svc.CreateTenantInvitation(ctx, mAdminID, SessionSignIn{}, mTestTenant, "colleague@acme.com", RoleMember, "")
	require.NoError(t, err, "the cooldown is per recipient")

	f.svc.nowFunc = func() time.Time {
		return start.Add(config.DefaultTenantInvitationResendCooldownSeconds*time.Second + time.Second)
	}
	_, err = f.svc.CreateTenantInvitation(ctx, mAdminID, SessionSignIn{}, mTestTenant, mInvitee, RoleMember, "")
	require.NoError(t, err, "a resend after the cooldown is accepted")
}

// A tenant past its cap in the window is refused until the window moves on;
// another tenant has its own cap.
func TestCreateTenantInvitation_PerTenantCap(t *testing.T) {
	f := newMembershipFixture()
	f.svc.cfg = &config.Config{TenantInvitationMaxPerTenant: 2, TenantInvitationWindowSeconds: 3600}
	f.seedAdmin(mTestProject, mTestTenant, mAdminID)
	f.seedAdmin(mTestProject, "tenant-2", mAdminID)
	ctx := withProject(mTestProject)
	start := time.Now()
	f.svc.nowFunc = func() time.Time { return start }

	for _, addr := range []string{"a@acme.com", "b@acme.com"} {
		_, err := f.svc.CreateTenantInvitation(ctx, mAdminID, SessionSignIn{}, mTestTenant, addr, RoleMember, "")
		require.NoError(t, err)
	}
	_, err := f.svc.CreateTenantInvitation(ctx, mAdminID, SessionSignIn{}, mTestTenant, "c@acme.com", RoleMember, "")
	require.ErrorIs(t, err, ErrInvitationLimited)
	require.Equal(t, 2, f.mailer.count(), "a refused invitation sends no email")

	_, err = f.svc.CreateTenantInvitation(ctx, mAdminID, SessionSignIn{}, "tenant-2", "c@acme.com", RoleMember, "")
	require.NoError(t, err, "the cap is per tenant")

	f.svc.nowFunc = func() time.Time { return start.Add(time.Hour + time.Second) }
	_, err = f.svc.CreateTenantInvitation(ctx, mAdminID, SessionSignIn{}, mTestTenant, "c@acme.com", RoleMember, "")
	require.NoError(t, err, "the window has moved on")
}

func TestCreateTenantInvitation_PropagatesStoreError(t *testing.T) {
	f := newMembershipFixture()
	f.seedAdmin(mTestProject, mTestTenant, mAdminID)
	f.invitations.createErr = errBoom

	_, err := f.svc.CreateTenantInvitation(withProject(mTestProject), mAdminID, SessionSignIn{}, mTestTenant, mInvitee, RoleMember, "")
	require.ErrorIs(t, err, errBoom)
}

// ── AcceptTenantInvitation ───────────────────────────────────────────────

// seedInvite creates a pending invite for mInvitee and returns the raw token.
func (f *membershipFixture) seedInvite(t *testing.T) string {
	t.Helper()
	f.seedAdmin(mTestProject, mTestTenant, mAdminID)
	out, err := f.svc.CreateTenantInvitation(withProject(mTestProject), mAdminID, SessionSignIn{}, mTestTenant, mInvitee, RoleAdmin, "")
	require.NoError(t, err)
	// Recover the raw token regardless of mailer config: re-derive it is not
	// possible (hash is one-way), so seedInvite always uses the no-mail path.
	require.NotEmpty(t, out.RawToken, "seedInvite requires the no-mail fixture")
	return out.RawToken
}

func TestAcceptTenantInvitation_MatchingEmailBecomesMember(t *testing.T) {
	f := newMembershipFixtureNoMail()
	rawToken := f.seedInvite(t)
	f.users.put(mTestProject, mInviteeID, "Invitee@Acme.com") // case-insensitive match
	ctx := withProject(mTestProject)

	m, err := f.svc.AcceptTenantInvitation(ctx, mInviteeID, SessionSignIn{}, rawToken)
	require.NoError(t, err)
	require.Equal(t, mInviteeID, m.UserID)
	require.Equal(t, RoleAdmin, m.Role, "membership takes the invitation's role")
	require.Equal(t, MembershipSourceInvited, m.Source)
	require.Equal(t, MembershipStatusActive, m.Status)

	// The membership is persisted.
	stored, _ := f.memberships.GetMembership(context.Background(), mTestProject, mTestTenant, mInviteeID)
	require.NotNil(t, stored)
	require.Equal(t, RoleAdmin, stored.Role)

	// The invitation is marked accepted.
	invs, _ := f.invitations.ListInvitationsForTenant(context.Background(), mTestProject, mTestTenant)
	require.Len(t, invs, 1)
	require.Equal(t, InvitationStatusAccepted, invs[0].Status)
	require.NotZero(t, invs[0].AcceptedAtMs)
}

// An invitation sent as owner before no invitation could give ownership is
// refused when accepted, and grants nothing: ownership moves only by
// transfer.
func TestAcceptTenantInvitation_OwnerInvitationIsRefused(t *testing.T) {
	f := newMembershipFixtureNoMail()
	rawToken := f.seedInvite(t)
	for _, inv := range f.invitations.byID {
		inv.Role = RoleOwner
	}
	f.users.put(mTestProject, mInviteeID, mInvitee)

	_, err := f.svc.AcceptTenantInvitation(withProject(mTestProject), mInviteeID, SessionSignIn{}, rawToken)
	require.ErrorIs(t, err, ErrPermissionDenied)
	require.ErrorContains(t, err, "cannot give ownership")
	stored, _ := f.memberships.GetMembership(context.Background(), mTestProject, mTestTenant, mInviteeID)
	require.Nil(t, stored, "no membership was granted")
}

func TestAcceptTenantInvitation_WrongEmailDenied(t *testing.T) {
	f := newMembershipFixtureNoMail()
	rawToken := f.seedInvite(t)
	f.users.put(mTestProject, "user-eve", "eve@evil.com") // does NOT match the invitee email
	ctx := withProject(mTestProject)

	_, err := f.svc.AcceptTenantInvitation(ctx, "user-eve", SessionSignIn{}, rawToken)
	require.ErrorIs(t, err, ErrPermissionDenied)

	// No membership was created for the wrong caller.
	stored, _ := f.memberships.GetMembership(context.Background(), mTestProject, mTestTenant, "user-eve")
	require.Nil(t, stored)
	// The invitation remains pending (not consumed by a failed accept).
	invs, _ := f.invitations.ListInvitationsForTenant(context.Background(), mTestProject, mTestTenant)
	require.Equal(t, InvitationStatusPending, invs[0].Status)
}

// The caller's address and the invitation's are compared in the canonical
// form sign-in resolves an account by: a plus tag or a Gmail-style variant of
// the invited mailbox is the same mailbox, a different non-ASCII letter is not.
func TestAcceptTenantInvitation_ComparesCanonicalAddresses(t *testing.T) {
	for _, tc := range []struct {
		callerEmail string
		wantErr     error
	}{
		{"INVITEE+team@acme.com", nil},             // a +tag is dropped on every domain, not only Gmail
		{"inv.itee@acme.com", ErrPermissionDenied}, // dots are dropped only at Gmail
		{"invitée@acme.com", ErrPermissionDenied},
		{"invitee@acme.co", ErrPermissionDenied},
	} {
		t.Run(tc.callerEmail, func(t *testing.T) {
			f := newMembershipFixtureNoMail()
			rawToken := f.seedInvite(t)
			f.users.put(mTestProject, mInviteeID, tc.callerEmail)
			_, err := f.svc.AcceptTenantInvitation(withProject(mTestProject), mInviteeID, SessionSignIn{}, rawToken)
			if tc.wantErr == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, tc.wantErr)
		})
	}
}

// An invitation is stored in canonical form, so the one-open-invite rule and
// the accept check see the invited mailbox however it was typed.
func TestCreateTenantInvitation_StoresCanonicalEmail(t *testing.T) {
	f := newMembershipFixtureNoMail()
	f.seedAdmin(mTestProject, mTestTenant, mAdminID)
	_, err := f.svc.CreateTenantInvitation(withProject(mTestProject), mAdminID, SessionSignIn{}, mTestTenant, "  Invitee+Team@ACME.com ", RoleMember, "")
	require.NoError(t, err)
	invs, err := f.invitations.ListInvitationsForTenant(context.Background(), mTestProject, mTestTenant)
	require.NoError(t, err)
	require.Len(t, invs, 1)
	require.Equal(t, mInvitee, invs[0].Email)
}

func TestAcceptTenantInvitation_UnknownTokenNotFound(t *testing.T) {
	f := newMembershipFixtureNoMail()
	f.users.put(mTestProject, mInviteeID, mInvitee)

	_, err := f.svc.AcceptTenantInvitation(withProject(mTestProject), mInviteeID, SessionSignIn{}, "deadbeef")
	require.ErrorIs(t, err, ErrNotFound)
}

func TestAcceptTenantInvitation_ExpiredTokenDeniedAndMarkedExpired(t *testing.T) {
	f := newMembershipFixtureNoMail()
	rawToken := f.seedInvite(t)
	f.users.put(mTestProject, mInviteeID, mInvitee)

	// Fast-forward time past the invitation expiry.
	f.svc.nowFunc = func() time.Time {
		return time.Now().Add(time.Duration(config.DefaultTenantInvitationExpirySeconds)*time.Second + time.Hour)
	}

	_, err := f.svc.AcceptTenantInvitation(withProject(mTestProject), mInviteeID, SessionSignIn{}, rawToken)
	require.ErrorIs(t, err, ErrPermissionDenied)

	invs, _ := f.invitations.ListInvitationsForTenant(context.Background(), mTestProject, mTestTenant)
	require.Equal(t, InvitationStatusExpired, invs[0].Status, "expired invite is marked expired")
}

func TestAcceptTenantInvitation_DoubleAcceptDenied(t *testing.T) {
	f := newMembershipFixtureNoMail()
	rawToken := f.seedInvite(t)
	f.users.put(mTestProject, mInviteeID, mInvitee)
	ctx := withProject(mTestProject)

	_, err := f.svc.AcceptTenantInvitation(ctx, mInviteeID, SessionSignIn{}, rawToken)
	require.NoError(t, err)

	// Second redemption of the now-accepted token is rejected.
	_, err = f.svc.AcceptTenantInvitation(ctx, mInviteeID, SessionSignIn{}, rawToken)
	require.ErrorIs(t, err, ErrPermissionDenied)
}

func TestAcceptTenantInvitation_RejectsMissingProjectCallerToken(t *testing.T) {
	f := newMembershipFixtureNoMail()

	_, err := f.svc.AcceptTenantInvitation(context.Background(), mInviteeID, SessionSignIn{}, "tok")
	require.ErrorIs(t, err, ErrPermissionDenied, "no project")

	_, err = f.svc.AcceptTenantInvitation(withProject(mTestProject), "", SessionSignIn{}, "tok")
	require.ErrorIs(t, err, ErrUnauthenticated, "no caller")

	_, err = f.svc.AcceptTenantInvitation(withProject(mTestProject), mInviteeID, SessionSignIn{}, "")
	require.ErrorIs(t, err, ErrInvalidArgument, "no token")
}

func TestAcceptTenantInvitation_UnknownCallerNotFound(t *testing.T) {
	f := newMembershipFixtureNoMail()
	rawToken := f.seedInvite(t)
	// caller id has no user row.

	_, err := f.svc.AcceptTenantInvitation(withProject(mTestProject), "ghost", SessionSignIn{}, rawToken)
	require.ErrorIs(t, err, ErrNotFound)
}

// The accepting caller is looked up in the invitation's project: an account
// at the invited address in another project is not the invitee.
func TestAcceptTenantInvitation_CallerOfAnotherProjectNotFound(t *testing.T) {
	f := newMembershipFixtureNoMail()
	rawToken := f.seedInvite(t)
	f.users.put("proj-other", mInviteeID, mInvitee)

	_, err := f.svc.AcceptTenantInvitation(withProject(mTestProject), mInviteeID, SessionSignIn{}, rawToken)
	require.ErrorIs(t, err, ErrNotFound)

	f.users.put(mTestProject, mInviteeID, mInvitee)
	_, err = f.svc.AcceptTenantInvitation(withProject(mTestProject), mInviteeID, SessionSignIn{}, rawToken)
	require.NoError(t, err)
}

// RepositoryUserDirectory binds the repository to the named project for each
// lookup.
func TestRepositoryUserDirectory_BindsTheProject(t *testing.T) {
	repo := &projectBindingRepo{users: map[string]*User{"proj-2/u-1": {ID: "u-1"}}}
	dir := RepositoryUserDirectory(repo)

	u, err := dir.GetUserInProject(context.Background(), "proj-2", "u-1")
	require.NoError(t, err)
	require.NotNil(t, u)
	require.Equal(t, "u-1", u.ID)

	u, err = dir.GetUserInProject(context.Background(), "proj-1", "u-1")
	require.NoError(t, err)
	require.Nil(t, u)
}

// projectBindingRepo is a Repository whose GetUser reads only the users of
// the project WithProject bound it to.
type projectBindingRepo struct {
	Repository
	project string
	users   map[string]*User
}

func (r *projectBindingRepo) WithProject(projectID string) Repository {
	return &projectBindingRepo{project: projectID, users: r.users}
}

func (r *projectBindingRepo) GetUser(_ context.Context, userID string) (*User, error) {
	return r.users[r.project+"/"+userID], nil
}

// ── ListTenantInvitations / ListTenantMembers ────────────────────────────

func TestListTenantInvitations_AdminGated(t *testing.T) {
	f := newMembershipFixtureNoMail()
	f.seedAdmin(mTestProject, mTestTenant, mAdminID)
	ctx := withProject(mTestProject)
	_, err := f.svc.CreateTenantInvitation(ctx, mAdminID, SessionSignIn{}, mTestTenant, mInvitee, RoleMember, "")
	require.NoError(t, err)

	invs, err := f.svc.ListTenantInvitations(ctx, mAdminID, SessionSignIn{}, mTestTenant)
	require.NoError(t, err)
	require.Len(t, invs, 1)

	// A non-admin caller is denied.
	_, err = f.svc.ListTenantInvitations(ctx, "stranger", SessionSignIn{}, mTestTenant)
	require.ErrorIs(t, err, ErrPermissionDenied)
}

func TestListTenantMembers_AdminGated(t *testing.T) {
	f := newMembershipFixture()
	f.seedAdmin(mTestProject, mTestTenant, mAdminID)
	f.seedMember(mTestProject, mTestTenant, "user-bob", RoleMember)
	ctx := withProject(mTestProject)

	members, err := f.svc.ListTenantMembers(ctx, mAdminID, SessionSignIn{}, mTestTenant)
	require.NoError(t, err)
	require.Len(t, members, 2)

	_, err = f.svc.ListTenantMembers(ctx, "stranger", SessionSignIn{}, mTestTenant)
	require.ErrorIs(t, err, ErrPermissionDenied)
}

// ── RemoveTenantMember ───────────────────────────────────────────────────

func TestRemoveTenantMember_RemovesNonOwner(t *testing.T) {
	f := newMembershipFixture()
	f.seedAdmin(mTestProject, mTestTenant, mAdminID)
	f.seedMember(mTestProject, mTestTenant, "user-bob", RoleMember)
	ctx := withProject(mTestProject)

	err := f.svc.RemoveTenantMember(ctx, mAdminID, SessionSignIn{}, mTestTenant, "user-bob", "", "")
	require.NoError(t, err)

	stored, _ := f.memberships.GetMembership(context.Background(), mTestProject, mTestTenant, "user-bob")
	require.Nil(t, stored)
}

func TestRemoveTenantMember_LastOwnerGuard(t *testing.T) {
	f := newMembershipFixture()
	f.seedAdmin(mTestProject, mTestTenant, mAdminID) // the only owner
	ctx := withProject(mTestProject)

	// Removing the sole owner (even self-removal) is refused.
	err := f.svc.RemoveTenantMember(ctx, mAdminID, SessionSignIn{}, mTestTenant, mAdminID, "", "")
	require.ErrorIs(t, err, ErrLastOwner)

	// The owner is still present.
	stored, _ := f.memberships.GetMembership(context.Background(), mTestProject, mTestTenant, mAdminID)
	require.NotNil(t, stored)
}

func TestRemoveTenantMember_OwnerRemovableWhenAnotherOwnerRemains(t *testing.T) {
	f := newMembershipFixture()
	f.seedAdmin(mTestProject, mTestTenant, mAdminID)
	f.seedMember(mTestProject, mTestTenant, "user-co-owner", RoleOwner)
	ctx := withProject(mTestProject)

	// Self-removal is fine because another active owner remains.
	err := f.svc.RemoveTenantMember(ctx, mAdminID, SessionSignIn{}, mTestTenant, mAdminID, "", "")
	require.NoError(t, err)

	stored, _ := f.memberships.GetMembership(context.Background(), mTestProject, mTestTenant, mAdminID)
	require.Nil(t, stored)
	// The co-owner survives.
	coOwner, _ := f.memberships.GetMembership(context.Background(), mTestProject, mTestTenant, "user-co-owner")
	require.NotNil(t, coOwner)
}

func TestRemoveTenantMember_RejectsNonAdmin(t *testing.T) {
	f := newMembershipFixture()
	f.seedMember(mTestProject, mTestTenant, "user-bob", RoleMember)

	err := f.svc.RemoveTenantMember(withProject(mTestProject), "user-bob", SessionSignIn{}, mTestTenant, "user-bob", "", "")
	require.ErrorIs(t, err, ErrPermissionDenied)
}

func TestRemoveTenantMember_UnknownTargetIsNoOp(t *testing.T) {
	f := newMembershipFixture()
	f.seedAdmin(mTestProject, mTestTenant, mAdminID)

	err := f.svc.RemoveTenantMember(withProject(mTestProject), mAdminID, SessionSignIn{}, mTestTenant, "nobody", "", "")
	require.NoError(t, err)
}

func TestRemoveTenantMember_RejectsBadInput(t *testing.T) {
	f := newMembershipFixture()
	f.seedAdmin(mTestProject, mTestTenant, mAdminID)
	ctx := withProject(mTestProject)

	err := f.svc.RemoveTenantMember(ctx, mAdminID, SessionSignIn{}, "", "user-bob", "", "")
	require.ErrorIs(t, err, ErrInvalidArgument, "blank tenant")

	err = f.svc.RemoveTenantMember(ctx, mAdminID, SessionSignIn{}, mTestTenant, "", "", "")
	require.ErrorIs(t, err, ErrInvalidArgument, "blank user")

	err = f.svc.RemoveTenantMember(context.Background(), mAdminID, SessionSignIn{}, mTestTenant, "user-bob", "", "")
	require.ErrorIs(t, err, ErrPermissionDenied, "no project")

	err = f.svc.RemoveTenantMember(withProject(mTestProject), "", SessionSignIn{}, mTestTenant, "user-bob", "", "")
	require.ErrorIs(t, err, ErrUnauthenticated, "no caller")
}

// ── Constructor defaults ─────────────────────────────────────────────────

func TestNewMembershipService_DefaultsLogger(t *testing.T) {
	svc := NewMembershipService(
		newFakeInvitationStore(), newFakeMembershipStore(), newFakeTenantStore(),
		newFakeUserDirectory(), &recordingMailer{}, false, nil, nil,
	)
	require.NotNil(t, svc.logger, "a nil logger must default to a no-op")
	require.NotNil(t, svc.nowFunc)
	// invitationTTL falls back to the default when cfg is nil.
	require.Equal(t, time.Duration(config.DefaultTenantInvitationExpirySeconds)*time.Second, svc.invitationTTL(context.Background()))
}

func TestMembershipService_InvitationTTLFromConfig(t *testing.T) {
	cfg := &config.Config{TenantInvitationExpirySeconds: 3600}
	svc := NewMembershipService(
		newFakeInvitationStore(), newFakeMembershipStore(), newFakeTenantStore(),
		newFakeUserDirectory(), &recordingMailer{}, false, cfg, nil,
	)
	require.Equal(t, time.Hour, svc.invitationTTL(context.Background()))
}

// Accepting an invitation never lowers a role the invitee already holds: an
// owner who accepts a member invitation stays the owner.
func TestAcceptTenantInvitation_NeverDemotes(t *testing.T) {
	f := newMembershipFixtureNoMail()
	rawToken := f.seedInvite(t)
	f.users.put(mTestProject, mInviteeID, mInvitee)
	_, err := f.memberships.UpsertMembership(context.Background(), &TenantMembership{
		ProjectID: mTestProject, TenantID: mTestTenant, UserID: mInviteeID,
		Source: MembershipSourceCreated, Role: RoleOwner, Status: MembershipStatusActive,
	})
	require.NoError(t, err)

	m, err := f.svc.AcceptTenantInvitation(withProject(mTestProject), mInviteeID, SessionSignIn{}, rawToken)
	require.NoError(t, err)
	require.Equal(t, RoleOwner, m.Role)
	stored, _ := f.memberships.GetMembership(context.Background(), mTestProject, mTestTenant, mInviteeID)
	require.Equal(t, RoleOwner, stored.Role, "the stored membership keeps the owner role")
	require.Equal(t, MembershipSourceCreated, stored.Source)
	invs, _ := f.invitations.ListInvitationsForTenant(context.Background(), mTestProject, mTestTenant)
	require.Equal(t, InvitationStatusAccepted, invs[0].Status, "the invitation is still used up")
}

// The per-inviter and per-recipient caps reach the store from config, and a
// refusal on either is logged with the recipient redacted.
func TestCreateTenantInvitation_SenderLimits(t *testing.T) {
	f := newMembershipFixture()
	f.svc.cfg = &config.Config{TenantInvitationMaxPerInviter: 7, TenantInvitationMaxPerRecipient: 2}
	core, logs := observer.New(zap.InfoLevel)
	f.svc.logger = zap.New(core)
	f.seedAdmin(mTestProject, mTestTenant, mAdminID)
	ctx := withProject(mTestProject)

	_, err := f.svc.CreateTenantInvitation(ctx, mAdminID, SessionSignIn{}, mTestTenant, mInvitee, RoleMember, "")
	require.NoError(t, err)
	require.Equal(t, 7, f.invitations.lastLimits.MaxPerInviter)
	require.Equal(t, 2, f.invitations.lastLimits.MaxPerRecipient)

	for _, refusal := range []error{ErrInviterLimited, ErrInvitationRecipientLimited} {
		f.invitations.createErr = refusal
		_, err = f.svc.CreateTenantInvitation(ctx, mAdminID, SessionSignIn{}, mTestTenant, "colleague@acme.com", RoleMember, "")
		require.ErrorIs(t, err, refusal)
	}
	entries := logs.FilterMessage("tenant_invitation_limited").All()
	require.Len(t, entries, 2)
	for _, e := range entries {
		require.Equal(t, mAdminID, e.ContextMap()["inviter_id"])
		require.NotContains(t, e.ContextMap()["to"], "colleague", "the recipient is redacted")
	}

	f.invitations.createErr = errBoom
	_, err = f.svc.CreateTenantInvitation(ctx, mAdminID, SessionSignIn{}, mTestTenant, "colleague@acme.com", RoleMember, "")
	require.ErrorIs(t, err, errBoom)
	require.Len(t, logs.FilterMessage("tenant_invitation_limited").All(), 2, "a store failure is not a limit")
}

// A tenant is administered only while it is claimed or latent: a suspended
// one, or one the store does not hold, refuses its admins.
func TestTenantAdmin_OnlyAClaimedOrLatentTenantIsAdministered(t *testing.T) {
	for status, refused := range map[string]bool{
		TenantStatusClaimed: false, TenantStatusLatent: false, TenantStatusSuspended: true, "": true,
	} {
		f := newMembershipFixture()
		f.seedAdmin(mTestProject, mTestTenant, mAdminID)
		key := mTestProject + "/" + mTestTenant
		if status == "" {
			delete(f.tenants.byID, key)
		} else {
			f.tenants.byID[key].Status = status
		}
		_, err := f.svc.ListTenantMembers(withProject(mTestProject), mAdminID, SessionSignIn{}, mTestTenant)
		if refused {
			require.ErrorIs(t, err, ErrPermissionDenied, "status %q", status)
		} else {
			require.NoError(t, err, "status %q", status)
		}
	}

	f := newMembershipFixture()
	f.seedAdmin(mTestProject, mTestTenant, mAdminID)
	f.tenants.getErr = errBoom
	_, err := f.svc.ListTenantMembers(withProject(mTestProject), mAdminID, SessionSignIn{}, mTestTenant)
	require.ErrorIs(t, err, errBoom, "a failed status read is not a verdict")
}

// A suspended tenant's admins can neither invite, list nor remove, and an
// invitation to it cannot be accepted; each refusal changes nothing.
func TestTenantAdmin_SuspendedTenantRefusesEveryAdminAction(t *testing.T) {
	f := newMembershipFixtureNoMail()
	rawToken := f.seedInvite(t)
	f.seedMember(mTestProject, mTestTenant, "user-bob", RoleMember)
	f.users.put(mTestProject, mInviteeID, mInvitee)
	f.tenants.byID[mTestProject+"/"+mTestTenant].Status = TenantStatusSuspended
	ctx := withProject(mTestProject)

	_, err := f.svc.CreateTenantInvitation(ctx, mAdminID, SessionSignIn{}, mTestTenant, "colleague@acme.com", RoleMember, "")
	require.ErrorIs(t, err, ErrPermissionDenied, "invite")
	_, err = f.svc.ListTenantInvitations(ctx, mAdminID, SessionSignIn{}, mTestTenant)
	require.ErrorIs(t, err, ErrPermissionDenied, "list invitations")
	_, err = f.svc.ListTenantMembers(ctx, mAdminID, SessionSignIn{}, mTestTenant)
	require.ErrorIs(t, err, ErrPermissionDenied, "list members")
	require.ErrorIs(t, f.svc.RemoveTenantMember(ctx, mAdminID, SessionSignIn{}, mTestTenant, "user-bob", "", ""), ErrPermissionDenied, "remove")
	_, err = f.svc.AcceptTenantInvitation(ctx, mInviteeID, SessionSignIn{}, rawToken)
	require.ErrorIs(t, err, ErrPermissionDenied, "accept")

	bob, _ := f.memberships.GetMembership(context.Background(), mTestProject, mTestTenant, "user-bob")
	require.NotNil(t, bob, "the refused removal removed no one")
	invitee, _ := f.memberships.GetMembership(context.Background(), mTestProject, mTestTenant, mInviteeID)
	require.Nil(t, invitee, "the refused acceptance made no member")
	invs, _ := f.invitations.ListInvitationsForTenant(context.Background(), mTestProject, mTestTenant)
	require.Len(t, invs, 1, "the refused invitation sent nothing")
	require.Equal(t, InvitationStatusPending, invs[0].Status)
}

// Accepting needs the address proven: an unverified account at the invited
// address is refused and the invitation stays open, to be accepted once the
// address is verified.
func TestAcceptTenantInvitation_UnverifiedEmailRefused(t *testing.T) {
	f := newMembershipFixtureNoMail()
	rawToken := f.seedInvite(t)
	f.users.set(mTestProject, &User{ID: mInviteeID, Email: mInvitee})
	ctx := withProject(mTestProject)

	_, err := f.svc.AcceptTenantInvitation(ctx, mInviteeID, SessionSignIn{}, rawToken)
	require.ErrorIs(t, err, ErrEmailVerificationRequired)
	m, _ := f.memberships.GetMembership(context.Background(), mTestProject, mTestTenant, mInviteeID)
	require.Nil(t, m)
	invs, _ := f.invitations.ListInvitationsForTenant(context.Background(), mTestProject, mTestTenant)
	require.Len(t, invs, 1)
	require.Equal(t, InvitationStatusPending, invs[0].Status)

	f.users.put(mTestProject, mInviteeID, mInvitee)
	m, err = f.svc.AcceptTenantInvitation(ctx, mInviteeID, SessionSignIn{}, rawToken)
	require.NoError(t, err)
	require.Equal(t, MembershipStatusActive, m.Status)
}
