package service

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"time"

	"github.com/elloloop/identity/internal/observability"

	"go.uber.org/zap"

	"github.com/elloloop/identity/pkg/audit"
)

// InitiateQrLoginResult is the value returned by InitiateQrLogin.
type InitiateQrLoginResult struct {
	SessionID  string
	QRURL      string
	PollSecret string
	ExpiresIn  int32
}

// ── InitiateQrLogin ────────────────────────────────────────────────────

// InitiateQrLogin creates a new QR login session for an unauthenticated device.
// The returned PollSecret is shown only to the initiating device and must be
// presented on every PollQrLogin call; it is NEVER embedded in the QR URL.
func (s *AuthService) InitiateQrLogin(ctx context.Context, deviceInfo, userAgent, ipAddr string) (*InitiateQrLoginResult, error) {
	ctx, err := s.activeProjectPolicyContext(ctx)
	if err != nil {
		return nil, err
	}
	base, err := appBaseURL(ctx, s.cfg)
	if err != nil {
		return nil, err
	}
	sessionID := generateSessionID()
	pollSecret := randomToken(32)
	now := s.nowMs()
	expiresIn := secondsToInt32(int(s.authPolicy(ctx).QRLoginExpiry() / time.Second))
	expiresAt := now + int64(expiresIn)*1000

	_, err = s.repo(ctx).CreateQrLoginSession(ctx, &QrLoginSessionRecord{
		SessionID:          sessionID,
		Status:             "pending",
		NewDeviceInfo:      deviceInfo,
		NewDeviceIP:        ipAddr,
		NewDeviceUserAgent: truncate(userAgent, maxStoredUserAgentBytes),
		PollSecretHash:     sha256Hex(pollSecret),
		ExpiresAt:          expiresAt,
		CreatedAt:          now,
		UpdatedAt:          now,
	})
	if err != nil {
		return nil, fmt.Errorf("creating QR login session: %w", err)
	}

	qrURL := base + "/qr-login/" + sessionID
	observability.LoggerFor(ctx, s.logger).Info(
		"qr_login_initiated",
		zap.String("device_info", deviceInfo),
		zap.Int32("expires_in", expiresIn),
	)
	return &InitiateQrLoginResult{
		SessionID:  sessionID,
		QRURL:      qrURL,
		PollSecret: pollSecret,
		ExpiresIn:  expiresIn,
	}, nil
}

// ── GetQrLoginSession ──────────────────────────────────────────────────

// GetQrLoginSession returns display-safe details of a QR login session.
func (s *AuthService) GetQrLoginSession(ctx context.Context, sessionID string) (*QrSessionInfo, error) {
	if sessionID == "" {
		return nil, fmt.Errorf("%w: session_id is required", ErrInvalidArgument)
	}

	session, err := s.repo(ctx).FindQrLoginSession(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	if session == nil {
		return nil, fmt.Errorf("%w: QR login session not found", ErrNotFound)
	}

	status := session.Status
	now := s.nowMs()
	if status == "pending" && session.ExpiresAt < now {
		_ = s.repo(ctx).UpdateQrLoginSession(ctx, session.NodeID, map[string]any{
			"status": "expired", "updated_at": now,
		})
		status = "expired"
	}

	return &QrSessionInfo{
		Status:        status,
		NewDeviceInfo: session.NewDeviceInfo,
		NewDeviceIP:   session.NewDeviceIP,
		ExpiresAt:     msToTime(session.ExpiresAt),
	}, nil
}

// ── ApproveQrLogin ─────────────────────────────────────────────────────

// ApproveQrLogin approves or rejects a QR login session. Returns the new
// status. A session a recovery email opened may reject one but not approve
// it (ErrRecoverySession): the session the hand-off opens would not carry
// that sign-in's amr, and so would escape what binds it. A session no one
// vouched for (AMRUnvouched) may be such a session, and is refused the same
// wherever it is treated as one (SessionSignIn.treatedAsRecoverySession), and
// elsewhere while a recovery hold is in force on the account.
func (s *AuthService) ApproveQrLogin(ctx context.Context, sessionID string, approve bool, userID string, signIn SessionSignIn, ipAddr, userAgent string) (string, error) {
	if sessionID == "" {
		return "", fmt.Errorf("%w: session_id is required", ErrInvalidArgument)
	}

	session, err := s.repo(ctx).FindQrLoginSession(ctx, sessionID)
	if err != nil {
		return "", err
	}
	if session == nil {
		return "", fmt.Errorf("%w: QR login session not found", ErrNotFound)
	}

	now := s.nowMs()
	if session.ExpiresAt < now {
		if session.Status == "pending" {
			_ = s.repo(ctx).UpdateQrLoginSession(ctx, session.NodeID, map[string]any{
				"status": "expired", "updated_at": now,
			})
		}
		return "", ErrQrLoginExpired
	}

	if session.Status != "pending" {
		return "", fmt.Errorf("%w: status=%s", ErrQrLoginNotPending, session.Status)
	}

	var newStatus string
	if approve {
		if err := s.refuseRecoverySessionApproval(ctx, userID, signIn, now); err != nil {
			return "", err
		}
		if err := s.checkQrApprover(ctx, userID, ipAddr, userAgent); err != nil {
			return "", err
		}
		newStatus = "approved"
		err = s.repo(ctx).UpdateQrLoginSession(ctx, session.NodeID, map[string]any{
			"status":               "approved",
			"user_id":              userID,
			"approved_device_info": truncate(userAgent, maxStoredUserAgentBytes),
			"updated_at":           now,
		})
		s.audit.Log(
			ctx, audit.EventQrLoginApproved,
			audit.WithActor(userID),
			audit.WithSuccess(true),
		)
	} else {
		newStatus = "rejected"
		err = s.repo(ctx).UpdateQrLoginSession(ctx, session.NodeID, map[string]any{
			"status":     "rejected",
			"updated_at": now,
		})
		s.audit.Log(
			ctx, audit.EventQrLoginRejected,
			audit.WithActor(userID),
			audit.WithSuccess(true),
		)
	}
	if err != nil {
		return "", fmt.Errorf("updating QR login session: %w", err)
	}

	observability.LoggerFor(ctx, s.logger).Info(
		"qr_login_decision",
		zap.String("user_id", userID),
		zap.Bool("approved", approve),
	)
	return newStatus, nil
}

// refuseRecoverySessionApproval refuses (ErrRecoverySession) a QR approval
// by a session treated as one a recovery email opened, and by one that may
// have been opened that way while a recovery hold is in force on userID's
// account at nowMs.
func (s *AuthService) refuseRecoverySessionApproval(ctx context.Context, userID string, signIn SessionSignIn, nowMs int64) error {
	if !signIn.mayBeRecoverySession() {
		return nil
	}
	if !signIn.treatedAsRecoverySession(recoveryEmailsConfig(ProjectScopeFromContext(ctx))) {
		if err := recoveryHoldOn(ctx, s.repo(ctx), userID, nowMs); !errors.Is(err, ErrRecoveryHold) {
			return err
		}
	}
	return fmt.Errorf("%w: sign in on the other device instead", ErrRecoverySession)
}

// checkQrApprover refuses an approval from an account that could not sign in
// itself: a still-valid access token outlives a deactivation or a lockout, and
// the approval is a sign-in for another device. The poll re-checks at
// collection, since the account can change after approving.
func (s *AuthService) checkQrApprover(ctx context.Context, userID, ipAddr, userAgent string) error {
	user, err := s.GetCurrentUser(ctx, userID)
	if err != nil {
		return err
	}
	return s.checkAccountStatus(ctx, user, ipAddr, userAgent, sessionGateQrApprove)
}

// qrApprovalCollectionGrace is how long past its window an approved hand-off
// can still be collected. An approval may land just before the window closes,
// and the device only sees it at its next poll; the grace covers a client's
// poll interval with room to spare while keeping a refused hand-off from
// outliving its window by much.
const qrApprovalCollectionGrace = 30 * time.Second

// qrCollectionClosed reports whether an open (pending or approved) session is
// past the point a poll may collect it.
func qrCollectionClosed(session *QrLoginSessionRecord, nowMs int64) bool {
	switch session.Status {
	case "pending":
		return session.ExpiresAt < nowMs
	case "approved":
		return session.ExpiresAt+qrApprovalCollectionGrace.Milliseconds() < nowMs
	}
	return false
}

// ── PollQrLogin ────────────────────────────────────────────────────────

// PollQrLogin polls a QR login session. When approved, atomically
// consumes the session and issues tokens. Returns (status, user,
// accessToken, refreshToken, error). pollSecret must match the value
// returned by InitiateQrLogin; otherwise the session appears "expired"
// to the caller — a stolen QR URL alone is useless.
//
// Multi-replica correctness: the approved→consumed transition runs
// through the repository's ConsumeQrLoginSession compare-and-set
// primitive BEFORE tokens are minted, so only one of N concurrent
// pollers against the same approved session can complete the flow.
// The loser sees status="consumed" on the next poll cycle.
func (s *AuthService) PollQrLogin(ctx context.Context, sessionID, pollSecret, ipAddr, userAgent string) (*PollQrResult, error) {
	ctx, err := s.activeProjectPolicyContext(ctx)
	if err != nil {
		return nil, err
	}
	if sessionID == "" {
		return nil, fmt.Errorf("%w: session_id is required", ErrInvalidArgument)
	}
	if pollSecret == "" {
		return &PollQrResult{Status: "expired"}, nil
	}

	session, err := s.repo(ctx).FindQrLoginSession(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	if session == nil {
		// Do not distinguish "never existed" from "expired" -- both
		// look the same to a brute-force attacker.
		return &PollQrResult{Status: "expired"}, nil
	}

	if subtle.ConstantTimeCompare([]byte(sha256Hex(pollSecret)), []byte(session.PollSecretHash)) != 1 {
		return &PollQrResult{Status: "expired"}, nil
	}

	now := s.nowMs()
	status := session.Status

	// An approved session expires too: a sign-in refused below leaves it
	// approved, and the hand-off must not outlive its window (and its
	// collection grace) waiting for the account to become eligible.
	if qrCollectionClosed(session, now) {
		_ = s.repo(ctx).UpdateQrLoginSession(ctx, session.NodeID, map[string]any{
			"status": "expired", "updated_at": now,
		})
		return &PollQrResult{Status: "expired"}, nil
	}

	switch status {
	case "pending":
		return &PollQrResult{Status: "pending"}, nil
	case "rejected":
		return &PollQrResult{Status: "rejected"}, nil
	case "consumed":
		return &PollQrResult{Status: "consumed"}, nil
	case "expired":
		return &PollQrResult{Status: "expired"}, nil
	}

	// status == "approved" -- consume atomically, then mint tokens.
	if session.UserID == "" {
		observability.LoggerFor(ctx, s.logger).Error("qr_login_approved_without_user", zap.String("node_id", session.NodeID))
		return nil, errors.New("approved session has no user")
	}

	user, err := s.repo(ctx).GetUser(ctx, session.UserID)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, fmt.Errorf("%w: user not found", ErrNotFound)
	}

	// QR completion mints an INDEPENDENT session for the scanning device, so it
	// is its own door and needs its own gates: the approval only proves the
	// approver was admitted when they approved, and the token pair issued here
	// outlives that. Without them, an account deactivated or locked after
	// approving, or a project that tightened its access policy, would keep
	// receiving sessions through QR. They run before the consume so a refusal
	// leaves the hand-off approved: once the account is eligible (its address
	// verified, say) the device's next poll within the window completes.
	if ctx, err = s.activeProjectPolicyContext(ctx); err != nil {
		return nil, err
	}
	if err := s.checkAccountStatus(ctx, user, ipAddr, userAgent, sessionGateQrPoll); err != nil {
		return nil, err
	}
	if !user.IsAnonymous {
		if err := s.enforceAccountAccessLogin(ctx, user); err != nil {
			return nil, err
		}
	}
	if err := s.enforceVerifiedEmail(ctx, user, ipAddr, userAgent, sessionGateQrPoll); err != nil {
		return nil, err
	}

	// Serialize approved→consumed at the repository layer. Two replicas
	// observing the same approved session race here; exactly one wins
	// and proceeds to mint tokens. The loser sees ErrQrLoginNotPending
	// and surfaces "consumed" — the same shape another caller would see
	// after the winner committed.
	if err := s.repo(ctx).ConsumeQrLoginSession(ctx, session.NodeID, now); err != nil {
		if errors.Is(err, ErrQrLoginNotPending) {
			return &PollQrResult{Status: "consumed"}, nil
		}
		return nil, fmt.Errorf("consuming QR login session: %w", err)
	}

	// A QR handoff proves no credential on this device: the session it opens
	// is new (its own absolute lifetime) but carries no auth_time, so it never
	// counts as a recent sign-in, and its refreshes carry none either. It is
	// still a sign-in for a pending deletion: the approving device signed in.
	accessToken, refreshToken, err := s.issueSignInTokens(ctx, user, ipAddr, userAgent, 0, 0, "", credentialEnrollment{})
	if err != nil {
		return nil, err
	}

	observability.LoggerFor(ctx, s.logger).Info("qr_login_completed", zap.String("user_id", user.ID))

	return &PollQrResult{
		Status:       "approved",
		User:         user,
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		ExpiresIn:    s.accessTokenExpiresIn(ctx, user),
	}, nil
}
