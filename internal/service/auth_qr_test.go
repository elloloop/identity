package service

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/pkg/audit"
)

// approvedQrLogin initiates a QR login and approves it as user, returning the
// session id and the poll secret the scanning device holds.
func approvedQrLogin(ctx context.Context, t *testing.T, svc *AuthService, user *User) (string, string) {
	t.Helper()
	init, err := svc.InitiateQrLogin(ctx, "Phone", "agent", "10.0.0.1")
	require.NoError(t, err)
	status, err := svc.ApproveQrLogin(ctx, init.SessionID, true, user.ID, SessionSignIn{}, "", "approver")
	require.NoError(t, err)
	require.Equal(t, "approved", status)
	return init.SessionID, init.PollSecret
}

func requireQrSessionStatus(ctx context.Context, t *testing.T, repo *fakeRepo, sessionID, want string) {
	t.Helper()
	session, err := repo.FindQrLoginSession(ctx, sessionID)
	require.NoError(t, err)
	require.NotNil(t, session)
	assert.Equal(t, want, session.Status)
}

func refreshTokenCount(repo *fakeRepo, userID string) int {
	repo.mu.Lock()
	defer repo.mu.Unlock()
	n := 0
	for _, rt := range repo.refreshTokens {
		if rt.UserID == userID {
			n++
		}
	}
	return n
}

// An account that may not sign in by any other path gets no session through a
// QR hand-off either, and the refusal leaves the hand-off approved: once the
// account is eligible again, the device's next poll in the window completes.
func TestPollQrLogin_IneligibleAccountRefusedBeforeConsuming(t *testing.T) {
	open := WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{Links: hostLinksChoice, EmailDelivery: testHostMail, ProjectID: "p", Access: ProjectAccessConfig{Mode: AccessModeOpen}}))
	cases := []struct {
		name    string
		refuse  map[string]any
		restore map[string]any
		access  string
		wantErr error
	}{
		{
			name:    "deactivated",
			refuse:  map[string]any{"status": StatusDeactivated},
			restore: map[string]any{"status": StatusActive},
			access:  AccessModeOpen,
			wantErr: ErrAccountNotActive,
		},
		{
			name:    "invited",
			refuse:  map[string]any{"status": StatusInvited},
			restore: map[string]any{"status": StatusActive},
			access:  AccessModeOpen,
			wantErr: ErrInvitationPending,
		},
		{
			name:    "locked",
			refuse:  map[string]any{"locked_until": time.Now().Add(time.Hour).UnixMilli()},
			restore: map[string]any{"locked_until": int64(0)},
			access:  AccessModeOpen,
			wantErr: ErrAccountLocked,
		},
		{
			name:    "project closed",
			access:  AccessModeClosed,
			wantErr: ErrAccessNotAllowed,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := newFakeRepo()
			svc := newTestAuthService(t, repo)
			user := seedUser(repo, "qr-gate@example.com", "", StatusActive)
			sessionID, secret := approvedQrLogin(open, t, svc, user)
			if tc.refuse != nil {
				require.NoError(t, repo.UpdateUser(open, user.ID, tc.refuse))
			}

			for range 2 {
				res, err := svc.PollQrLogin(WithProjectScope(open, hostPolicyScope(&ProjectScope{Links: hostLinksChoice, EmailDelivery: testHostMail, ProjectID: "p", Access: ProjectAccessConfig{Mode: tc.access}})), sessionID, secret, "10.0.0.1", "agent")
				require.ErrorIs(t, err, tc.wantErr, "a retry is refused the same way")
				assert.Nil(t, res)
			}
			requireQrSessionStatus(open, t, repo, sessionID, "approved")
			assert.Zero(t, refreshTokenCount(repo, user.ID), "a refused hand-off writes no session")

			if tc.restore != nil {
				require.NoError(t, repo.UpdateUser(open, user.ID, tc.restore))
			}
			res, err := svc.PollQrLogin(open, sessionID, secret, "10.0.0.1", "agent")
			require.NoError(t, err)
			assert.Equal(t, "approved", res.Status)
			assert.NotEmpty(t, res.AccessToken)
			requireQrSessionStatus(open, t, repo, sessionID, "consumed")
		})
	}
}

// With verification required, a QR hand-off into an account whose address is
// unproven is refused before it is consumed, audited at the QR poll gate and
// sent a verification email; once the address is verified the same hand-off
// completes.
func TestPollQrLogin_UnverifiedAddressRefusedBeforeConsuming(t *testing.T) {
	svc, repo, rec := newAuthSvcWithMailer(t)
	writer := newRecordingAuditWriter()
	svc.audit = audit.NewLogger(writer, "test-tenant", nil)
	svc.cfg.AuthRequireVerifiedEmail = true
	ctx := context.Background()
	user := seedUser(repo, "qr-unverified@example.com", "", StatusActive)
	require.NoError(t, repo.UpdateUser(ctx, user.ID, map[string]any{"email_verified": false, "email_verified_at": int64(0)}))
	sessionID, secret := approvedQrLogin(ctx, t, svc, user)

	res, err := svc.PollQrLogin(ctx, sessionID, secret, "10.0.0.1", "agent")
	require.ErrorIs(t, err, ErrEmailVerificationRequired)
	assert.Nil(t, res)
	requireQrSessionStatus(ctx, t, repo, sessionID, "approved")
	assert.Zero(t, refreshTokenCount(repo, user.ID))
	assert.Equal(t, 1, writer.countByEventTypeAndDetail("login_failure", "gate", "qr_poll"))
	assert.Len(t, rec.Sent(), 1, "a refused sign-in is sent a verification email")

	require.NoError(t, repo.UpdateUser(ctx, user.ID, map[string]any{"email_verified": true, "email_verified_at": time.Now().UnixMilli()}))
	res, err = svc.PollQrLogin(ctx, sessionID, secret, "10.0.0.1", "agent")
	require.NoError(t, err)
	assert.Equal(t, "approved", res.Status)
	assert.NotEmpty(t, res.AccessToken)

	res, err = svc.PollQrLogin(ctx, sessionID, secret, "10.0.0.1", "agent")
	require.NoError(t, err)
	assert.Equal(t, "consumed", res.Status)
}

// A device replaying a poll refused for an unverified address costs only the
// poll's own read once the address's resend is throttled: the throttle is
// checked before the verification mail reads or writes anything.
func TestPollQrLogin_ThrottledResendReadsNothing(t *testing.T) {
	svc, repo, rec := newAuthSvcWithMailer(t)
	svc.cfg.AuthRequireVerifiedEmail = true
	svc.emailThrottle = newKeyCooldown(0)
	svc.cfg.EmailSendCooldownSeconds = 60
	ctx := context.Background()
	user := seedUser(repo, "qr-replayer@example.com", "", StatusActive)
	require.NoError(t, repo.UpdateUser(ctx, user.ID, map[string]any{"email_verified": false, "email_verified_at": int64(0)}))
	sessionID, secret := approvedQrLogin(ctx, t, svc, user)
	_, err := svc.PollQrLogin(ctx, sessionID, secret, "10.0.0.1", "agent")
	require.ErrorIs(t, err, ErrEmailVerificationRequired)
	require.Len(t, rec.Sent(), 1)

	reads := 0
	repo.afterGetUserHook = func(*User) { reads++ }
	_, err = svc.PollQrLogin(ctx, sessionID, secret, "10.0.0.1", "agent")
	require.ErrorIs(t, err, ErrEmailVerificationRequired)
	assert.Equal(t, 1, reads, "only the poll reads the account")
	assert.Len(t, rec.Sent(), 1, "the resend is throttled")
}

// With async dispatch on, a poll refused for an unverified address returns
// without waiting on the verification mail, which still goes out.
func TestPollQrLogin_AsyncResendDoesNotBlock(t *testing.T) {
	svc, repo, _ := newAuthSvcWithMailer(t)
	enableAsyncEmailDispatch(t, svc)
	mailer := &blockingTransport{release: make(chan struct{}), sent: make(chan struct{})}
	svc.mailer = mailer
	svc.cfg.AuthRequireVerifiedEmail = true
	ctx := context.Background()
	user := seedUser(repo, "qr-unverified@example.com", "", StatusActive)
	require.NoError(t, repo.UpdateUser(ctx, user.ID, map[string]any{"email_verified": false, "email_verified_at": int64(0)}))
	sessionID, secret := approvedQrLogin(ctx, t, svc, user)

	done := make(chan error, 1)
	go func() {
		_, err := svc.PollQrLogin(ctx, sessionID, secret, "10.0.0.1", "agent")
		done <- err
	}()
	select {
	case err := <-done:
		require.ErrorIs(t, err, ErrEmailVerificationRequired)
	case <-time.After(2 * time.Second):
		close(mailer.release)
		t.Fatal("the refused poll waited on the verification mail")
	}
	close(mailer.release)
	select {
	case <-mailer.sent:
	case <-time.After(2 * time.Second):
		t.Fatal("the verification mail was not sent after the poll returned")
	}
}

// An approved hand-off that was not redeemed within its window expires, so a
// refused hand-off cannot wait indefinitely for its account to become
// eligible.
func TestPollQrLogin_ApprovedSessionExpires(t *testing.T) {
	repo := newFakeRepo()
	svc := newTestAuthService(t, repo)
	user := seedUser(repo, "qr-late@example.com", "", StatusActive)
	ctx := context.Background()
	sessionID, secret := approvedQrLogin(ctx, t, svc, user)

	svc.nowFunc = func() time.Time { return time.Now().Add(time.Hour) }
	res, err := svc.PollQrLogin(ctx, sessionID, secret, "10.0.0.1", "agent")
	require.NoError(t, err)
	assert.Equal(t, "expired", res.Status)
	assert.Empty(t, res.AccessToken)
	requireQrSessionStatus(ctx, t, repo, sessionID, "expired")
	assert.Zero(t, refreshTokenCount(repo, user.ID))
}

// A refused poll leaves the hand-off approved, so the device can replay it at
// will: each account's refusal is audited once per window for each reason,
// however often it polls, and the next window records it again.
func TestPollQrLogin_RefusalAuditPaced(t *testing.T) {
	cases := []struct {
		name    string
		refuse  func(svc *AuthService, now time.Time) map[string]any
		wantErr error
		count   func(w *recordingAuditWriter) int
	}{
		{
			name: "unverified address",
			refuse: func(svc *AuthService, _ time.Time) map[string]any {
				svc.cfg.AuthRequireVerifiedEmail = true
				return map[string]any{"email_verified": false, "email_verified_at": int64(0)}
			},
			wantErr: ErrEmailVerificationRequired,
			count: func(w *recordingAuditWriter) int {
				return w.countByEventTypeAndDetail("login_failure", "gate", "qr_poll")
			},
		},
		{
			name: "locked",
			refuse: func(_ *AuthService, now time.Time) map[string]any {
				return map[string]any{"locked_until": now.Add(time.Hour).UnixMilli()}
			},
			wantErr: ErrAccountLocked,
			count: func(w *recordingAuditWriter) int {
				return w.countByEventTypeAndDetail("login_locked", "gate", "qr_poll")
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := newFakeRepo()
			writer := newRecordingAuditWriter()
			svc := newTestAuthServiceWithAudit(t, repo, writer)
			ctx := context.Background()
			now := time.Now()
			svc.nowFunc = func() time.Time { return now }
			svc.cfg.QRLoginExpirySeconds = int(2 * replayedRefusalAuditWindow / time.Second)
			user := seedUser(repo, "qr-replayer@example.com", "", StatusActive)
			sessionID, secret := approvedQrLogin(ctx, t, svc, user)
			require.NoError(t, repo.UpdateUser(ctx, user.ID, tc.refuse(svc, now)))

			for range 5 {
				_, err := svc.PollQrLogin(ctx, sessionID, secret, "10.0.0.1", "agent")
				require.ErrorIs(t, err, tc.wantErr)
			}
			assert.Equal(t, 1, tc.count(writer))

			now = now.Add(replayedRefusalAuditWindow)
			_, err := svc.PollQrLogin(ctx, sessionID, secret, "10.0.0.1", "agent")
			require.ErrorIs(t, err, tc.wantErr)
			assert.Equal(t, 2, tc.count(writer), "the next window records the refusal again")
		})
	}
}

// An account that could not sign in itself cannot approve a hand-off into
// another device, and the refused approval leaves the hand-off pending. It
// may still reject one.
func TestApproveQrLogin_IneligibleApproverRefused(t *testing.T) {
	cases := []struct {
		name    string
		refuse  map[string]any
		wantErr error
	}{
		{name: "deactivated", refuse: map[string]any{"status": StatusDeactivated}, wantErr: ErrAccountNotActive},
		{name: "invited", refuse: map[string]any{"status": StatusInvited}, wantErr: ErrInvitationPending},
		{name: "locked", refuse: map[string]any{"locked_until": time.Now().Add(time.Hour).UnixMilli()}, wantErr: ErrAccountLocked},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := newFakeRepo()
			svc := newTestAuthService(t, repo)
			ctx := context.Background()
			user := seedUser(repo, "qr-approver@example.com", "", StatusActive)
			require.NoError(t, repo.UpdateUser(ctx, user.ID, tc.refuse))
			init, err := svc.InitiateQrLogin(ctx, "Phone", "agent", "10.0.0.1")
			require.NoError(t, err)

			status, err := svc.ApproveQrLogin(ctx, init.SessionID, true, user.ID, SessionSignIn{}, "10.0.0.2", "approver")
			require.ErrorIs(t, err, tc.wantErr)
			assert.Empty(t, status)
			requireQrSessionStatus(ctx, t, repo, init.SessionID, "pending")

			status, err = svc.ApproveQrLogin(ctx, init.SessionID, false, user.ID, SessionSignIn{}, "10.0.0.2", "approver")
			require.NoError(t, err)
			assert.Equal(t, "rejected", status)
		})
	}
}

// A locked approver keeps its access token, so it can repeat a refused
// approval at will: the refusal is audited at the approval gate once per
// window, and the next window records it again.
func TestApproveQrLogin_LockedApproverAuditPaced(t *testing.T) {
	repo := newFakeRepo()
	writer := newRecordingAuditWriter()
	svc := newTestAuthServiceWithAudit(t, repo, writer)
	ctx := context.Background()
	now := time.Now()
	svc.nowFunc = func() time.Time { return now }
	svc.cfg.QRLoginExpirySeconds = int(2 * replayedRefusalAuditWindow / time.Second)
	user := seedUser(repo, "qr-locked-approver@example.com", "", StatusActive)
	require.NoError(t, repo.UpdateUser(ctx, user.ID, map[string]any{"locked_until": now.Add(time.Hour).UnixMilli()}))
	init, err := svc.InitiateQrLogin(ctx, "Phone", "agent", "10.0.0.1")
	require.NoError(t, err)
	locked := func() int { return writer.countByEventTypeAndDetail("login_locked", "gate", "qr_approve") }

	for range 5 {
		_, err := svc.ApproveQrLogin(ctx, init.SessionID, true, user.ID, SessionSignIn{}, "10.0.0.2", "approver")
		require.ErrorIs(t, err, ErrAccountLocked)
	}
	assert.Equal(t, 1, locked())
	assert.Equal(t, 1, writer.countByEventType("login_locked"))

	now = now.Add(replayedRefusalAuditWindow)
	_, err = svc.ApproveQrLogin(ctx, init.SessionID, true, user.ID, SessionSignIn{}, "10.0.0.2", "approver")
	require.ErrorIs(t, err, ErrAccountLocked)
	assert.Equal(t, 2, locked(), "the next window records the refusal again")
}

// An approval from an account that no longer exists is refused.
func TestApproveQrLogin_UnknownApproverRefused(t *testing.T) {
	repo := newFakeRepo()
	svc := newTestAuthService(t, repo)
	ctx := context.Background()
	init, err := svc.InitiateQrLogin(ctx, "Phone", "agent", "10.0.0.1")
	require.NoError(t, err)

	_, err = svc.ApproveQrLogin(ctx, init.SessionID, true, "ghost", SessionSignIn{}, "10.0.0.2", "approver")
	require.ErrorIs(t, err, ErrNotFound)
	requireQrSessionStatus(ctx, t, repo, init.SessionID, "pending")
}

// An approval that lands just before the window closes can still be collected
// by the device's next poll, for a short grace past the window; a pending
// hand-off gets none, and an approved one expires once the grace is over.
func TestPollQrLogin_ApprovalCollectableJustPastWindow(t *testing.T) {
	repo := newFakeRepo()
	svc := newTestAuthService(t, repo)
	user := seedUser(repo, "qr-last-second@example.com", "", StatusActive)
	ctx := context.Background()
	start := time.Now()
	window := time.Duration(svc.cfg.QRLoginExpirySeconds) * time.Second
	at := func(d time.Duration) { svc.nowFunc = func() time.Time { return start.Add(d) } }

	at(0)
	pending, err := svc.InitiateQrLogin(ctx, "Phone", "agent", "10.0.0.1")
	require.NoError(t, err)
	collected, err := svc.InitiateQrLogin(ctx, "Phone", "agent", "10.0.0.1")
	require.NoError(t, err)
	late, err := svc.InitiateQrLogin(ctx, "Phone", "agent", "10.0.0.1")
	require.NoError(t, err)

	at(window - time.Second)
	for _, id := range []string{collected.SessionID, late.SessionID} {
		_, err = svc.ApproveQrLogin(ctx, id, true, user.ID, SessionSignIn{}, "10.0.0.2", "approver")
		require.NoError(t, err)
	}

	at(window + qrApprovalCollectionGrace)
	res, err := svc.PollQrLogin(ctx, collected.SessionID, collected.PollSecret, "10.0.0.1", "agent")
	require.NoError(t, err)
	assert.Equal(t, "approved", res.Status)
	assert.NotEmpty(t, res.AccessToken)

	res, err = svc.PollQrLogin(ctx, pending.SessionID, pending.PollSecret, "10.0.0.1", "agent")
	require.NoError(t, err)
	assert.Equal(t, "expired", res.Status)

	at(window + qrApprovalCollectionGrace + time.Millisecond)
	res, err = svc.PollQrLogin(ctx, late.SessionID, late.PollSecret, "10.0.0.1", "agent")
	require.NoError(t, err)
	assert.Equal(t, "expired", res.Status)
	assert.Empty(t, res.AccessToken)
	requireQrSessionStatus(ctx, t, repo, late.SessionID, "expired")
}
