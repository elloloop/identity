package service

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"

	"github.com/elloloop/identity/internal/observability"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/origin"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/emailaddr"
	"github.com/elloloop/identity/pkg/passkeys"
)

// ── BeginPasskeyRegistration ───────────────────────────────────────────

// BeginPasskeyRegistration generates WebAuthn registration options for the
// authenticated user. Returns (optionsJSON, challengeID, error). A session a
// recovery hold binds is refused (RecoveryHoldError): a passkey it
// registered would outlast the hold.
func (s *AuthService) BeginPasskeyRegistration(ctx context.Context, userID string, signIn SessionSignIn, deviceName string, enrolment bool) (string, string, error) {
	if err := refuseNonHumanIdentity(ctx, s.repo(ctx), userID); err != nil {
		return "", "", err
	}
	// Refused at BEGIN, not only at completion: this call persists a
	// challenge row, and the anonymous retention sweep does not reach the
	// challenge tables (no FK to users), so an anonymous caller could
	// accumulate rows the sweep never reclaims. Completion is guarded too.
	if err := s.refuseCredentialAttach(ctx, userID); err != nil {
		return "", "", err
	}
	if err := s.refuseHeldSession(ctx, userID, signIn); err != nil {
		return "", "", err
	}
	if err := s.fenceManagedCaller(ctx, userID, signIn, "passkey_registration"); err != nil {
		return "", "", err
	}
	if !enrolment {
		var err error
		ctx, err = s.credentialEnrollmentContext(ctx, userID, signIn)
		if err != nil {
			return "", "", err
		}
	}
	user, err := s.repo(ctx).GetUser(ctx, userID)
	if err != nil {
		return "", "", err
	}
	if user == nil {
		return "", "", fmt.Errorf("%w: user not found", ErrNotFound)
	}

	existing, err := s.repo(ctx).ListPasskeyCredentials(ctx, userID)
	if err != nil {
		return "", "", err
	}
	existingIDs := make([]string, 0, len(existing))
	for _, c := range existing {
		if c.CredentialID != "" {
			existingIDs = append(existingIDs, c.CredentialID)
		}
	}

	// The WebAuthn user entity labels the credential in the platform's passkey
	// manager. A managed child has no email and may have no display name, so
	// fall back to its project-unique username — otherwise the credential is
	// stored unlabelled and the child cannot tell it apart from any other.
	entityName := coalesce(user.Email, user.Username)
	relyingParty, err := s.passkeysFor(ctx)
	if err != nil {
		return "", "", err
	}
	optionsJSON, challengeB64, err := relyingParty.BeginRegistration(
		userID, entityName, coalesce(user.Name, entityName), existingIDs,
	)
	if err != nil {
		return "", "", fmt.Errorf("building registration options: %w", err)
	}

	now := s.nowMs()
	nodeID, err := s.repo(ctx).CreatePasskeyChallenge(ctx, &PasskeyChallengeRecord{
		Challenge:     challengeB64,
		UserID:        userID,
		ChallengeType: "registration",
		ExpiresAt:     now + s.cfg.PasskeyChallengeExpiry().Milliseconds(),
		CreatedAt:     now,
	})
	if err != nil {
		return "", "", fmt.Errorf("storing challenge: %w", err)
	}

	observability.LoggerFor(ctx, s.logger).Info(
		"passkey_registration_begin",
		zap.String("user_id", userID),
		zap.String("challenge_id", nodeID),
		zap.Int("existing_credentials", len(existingIDs)),
	)
	return optionsJSON, nodeID, nil
}

// ── CompletePasskeyRegistration ────────────────────────────────────────

// VerifyPasskeyEnrolmentTicket verifies a managed-child passkey-enrolment
// ticket (purpose `passkey_enrolment`, minted by CreateManagedChildAccount)
// and returns the child account id the ceremony enrols. The Connect layer
// calls it to resolve the account a session-less ceremony runs for; the
// ticket rides in the request BODY because a purpose JWT is never a session
// credential (the auth middleware refuses to authenticate one).
//
// The ticket is single-purpose but NOT single-use within its TTL: enrolling
// passkeys on two of the child's devices inside the window is legitimate.
func (s *AuthService) VerifyPasskeyEnrolmentTicket(ctx context.Context, ticket string) (string, error) {
	if ticket == "" {
		return "", fmt.Errorf("%w: enrolment ticket is required", ErrInvalidArgument)
	}
	claims, err := s.verifyPurposeTicket(ctx, ticket, tokenPurposePasskeyEnrolment)
	if err != nil {
		return "", err
	}
	return claims.Sub, nil
}

// CompletePasskeyRegistration verifies the attestation response and stores the
// new credential. When issueSession is true — the managed-child enrolment
// path, where the ceremony redeemed an enrolment ticket and the child has no
// session yet — it also issues the account's first token pair through the
// normal issuance chokepoint; the returned LoginResult is nil otherwise and
// the response shape is exactly what a session-authenticated completion
// returns. Refused like BeginPasskeyRegistration during a recovery hold.
func (s *AuthService) CompletePasskeyRegistration(ctx context.Context, userID string, signIn SessionSignIn, challengeID, credentialJSON, deviceName string, issueSession bool, ipAddr, userAgent string) (*PasskeyInfo, *LoginResult, error) {
	ctx, err := s.activeProjectPolicyContext(ctx)
	if err != nil {
		return nil, nil, err
	}
	if err := refuseNonHumanIdentity(ctx, s.repo(ctx), userID); err != nil {
		return nil, nil, err
	}
	if challengeID == "" || credentialJSON == "" {
		return nil, nil, fmt.Errorf("%w: challenge_id and credential_json are required", ErrInvalidArgument)
	}
	// A passkey is a permanent credential; an anonymous caller must go
	// through UpgradeAnonymousAccount so the flag is cleared with it.
	if err := s.refuseCredentialAttach(ctx, userID); err != nil {
		return nil, nil, err
	}
	if err := s.refuseHeldSession(ctx, userID, signIn); err != nil {
		return nil, nil, err
	}
	if err := s.fenceManagedCaller(ctx, userID, signIn, "passkey_registration"); err != nil {
		return nil, nil, err
	}
	if !issueSession {
		var err error
		ctx, err = s.credentialEnrollmentContext(ctx, userID, signIn)
		if err != nil {
			return nil, nil, err
		}
	}

	// On the managed-child enrolment path the ticket stood in for a session,
	// and up to its TTL may have passed since it was minted. Re-check the
	// account status BEFORE the credential is persisted, not only before the
	// session is issued: a guardian who deactivates a child mid-ceremony must
	// not end up with a permanent passkey attached to that account, ready to
	// authenticate the moment it is reactivated.
	if issueSession {
		enrolmentUser, statusErr := s.repo(ctx).GetUser(ctx, userID)
		if statusErr != nil {
			return nil, nil, statusErr
		}
		if enrolmentUser == nil {
			return nil, nil, fmt.Errorf("%w: user not found", ErrNotFound)
		}
		if ctx, statusErr = s.activeProjectPolicyContext(ctx); statusErr != nil {
			return nil, nil, statusErr
		}
		if statusErr := s.checkAccountStatus(ctx, enrolmentUser, ipAddr, userAgent, sessionGateSignIn); statusErr != nil {
			return nil, nil, statusErr
		}
	}

	challenge, err := s.repo(ctx).GetPasskeyChallenge(ctx, challengeID)
	if err != nil {
		return nil, nil, err
	}
	if challenge == nil {
		return nil, nil, fmt.Errorf("%w: challenge not found or already consumed", ErrNotFound)
	}
	if challenge.ChallengeType != "registration" {
		return nil, nil, fmt.Errorf("%w: challenge is not a registration challenge", ErrInvalidArgument)
	}
	if challenge.UserID != userID {
		return nil, nil, fmt.Errorf("%w: challenge does not belong to this user", ErrPermissionDenied)
	}
	if challenge.ExpiresAt < s.nowMs() {
		_ = s.repo(ctx).DeletePasskeyChallenge(ctx, challenge.NodeID)
		return nil, nil, fmt.Errorf("%w: challenge expired", ErrTokenExpired)
	}

	relyingParty, err := s.passkeysFor(ctx)
	if err != nil {
		return nil, nil, err
	}
	result, err := relyingParty.CompleteRegistration(credentialJSON, challenge.Challenge)
	if err != nil {
		observability.LoggerFor(ctx, s.logger).Warn(
			"passkey_registration_verify_failed",
			zap.String("user_id", userID), zap.Error(err),
		)
		return nil, nil, fmt.Errorf("%w: attestation verification failed", ErrInvalidArgument)
	}

	// Read before the insert: see withdrawPasskeyIfAddressProven.
	holder, err := s.repo(ctx).GetUser(ctx, userID)
	if err != nil {
		return nil, nil, err
	}
	if holder == nil {
		return nil, nil, fmt.Errorf("%w: user not found", ErrNotFound)
	}

	now := s.nowMs()
	_, err = s.repo(ctx).CreatePasskeyCredential(ctx, &PasskeyCredRecord{
		CredentialID:             result.CredentialID,
		UserID:                   userID,
		PublicKey:                result.PublicKey,
		ReauthenticationEligible: !issueSession,
		SignCount:                int64(result.SignCount),
		DeviceName:               deviceName,
		AAGUID:                   result.AAGUID,
		Transports:               result.Transports,
		BackupEligible:           result.BackupEligible,
		BackupState:              result.BackupState,
		CreatedAt:                now,
		LastUsedAt:               now,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("storing credential: %w", err)
	}

	// Single-use challenge -- delete it.
	_ = s.repo(ctx).DeletePasskeyChallenge(ctx, challenge.NodeID)
	if !holder.EmailVerified {
		if err := s.withdrawPasskeyIfAddressProven(ctx, userID, result.CredentialID); err != nil {
			return nil, nil, err
		}
	}

	observability.LoggerFor(ctx, s.logger).Info(
		"passkey_registered",
		zap.String("user_id", userID),
		zap.String("credential_id", result.CredentialID),
		zap.String("device_name", deviceName),
	)

	s.audit.Log(
		ctx, audit.EventPasskeyAdded,
		audit.WithActor(userID),
		audit.WithSuccess(true),
		audit.WithDetails(map[string]any{"credential_id": result.CredentialID}),
	)

	info := &PasskeyInfo{
		CredentialID:             result.CredentialID,
		ReauthenticationEligible: !issueSession,
		DeviceName:               deviceName,
		CreatedAt:                msToTime(now),
		LastUsedAt:               msToTime(now),
	}
	if !issueSession {
		return info, nil, nil
	}

	// Managed-child enrolment path: the ticket took the place of a session,
	// so completion issues the account's first one. The status was already
	// checked before the credential was written (above); re-read it here so
	// the session is issued from the committed row rather than a stale copy.
	// Token issuance goes through the normal chokepoint (issueTokens), so the
	// product age gate and the required-DOB gate apply exactly as on a login.
	user, err := s.repo(ctx).GetUser(ctx, userID)
	if err != nil {
		return nil, nil, err
	}
	if user == nil {
		return nil, nil, fmt.Errorf("%w: user not found", ErrNotFound)
	}
	if err := s.checkAccountStatus(ctx, user, ipAddr, userAgent, sessionGateSignIn); err != nil {
		return nil, nil, err
	}
	accessToken, refreshToken, err := s.issueTokens(ctx, user, ipAddr, userAgent, credentialEnrollment{})
	if err != nil {
		return nil, nil, err
	}
	s.audit.Log(
		ctx, audit.EventLoginSuccess,
		audit.WithActor(userID), audit.WithIP(ipAddr), audit.WithUserAgent(userAgent),
		audit.WithSuccess(true),
		audit.WithDetails(map[string]any{"method": "passkey_enrolment"}),
	)
	return info, &LoginResult{
		User:         user,
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		ExpiresIn:    s.accessTokenExpiresIn(ctx, user),
	}, nil
}

// ── BeginPasskeyLogin ──────────────────────────────────────────────────

// BeginPasskeyLogin generates WebAuthn authentication options.
// If email is provided, scopes to that user's credentials. Otherwise allows
// discoverable credentials (usernameless flow).
func (s *AuthService) BeginPasskeyLogin(ctx context.Context, email string) (string, string, error) {
	relyingParty, err := s.passkeysFor(ctx)
	if err != nil {
		return "", "", err
	}

	var allowedIDs []string
	// Looked up by the canonical form accounts are stored under. An address
	// with no mailbox once canonical names nobody, so it takes the same path
	// as an unknown one: an empty allow list.
	if canonical, usable := emailaddr.Mailbox(email); usable {
		user, err := s.repo(ctx).FindUserByEmail(ctx, canonical)
		if err != nil {
			return "", "", err
		}
		if user != nil {
			creds, err := s.repo(ctx).ListPasskeyCredentials(ctx, user.ID)
			if err != nil {
				return "", "", err
			}
			for _, c := range creds {
				if c.CredentialID != "" {
					allowedIDs = append(allowedIDs, c.CredentialID)
				}
			}
		}
		// If user doesn't exist or has no passkeys, fall through with empty
		// allow list to prevent email enumeration.
	}

	optionsJSON, challengeB64, err := relyingParty.BeginAuthentication(allowedIDs)
	if err != nil {
		return "", "", fmt.Errorf("building authentication options: %w", err)
	}

	now := s.nowMs()
	nodeID, err := s.repo(ctx).CreatePasskeyChallenge(ctx, &PasskeyChallengeRecord{
		Challenge:     challengeB64,
		ChallengeType: "authentication",
		ExpiresAt:     now + s.cfg.PasskeyChallengeExpiry().Milliseconds(),
		CreatedAt:     now,
	})
	if err != nil {
		return "", "", fmt.Errorf("storing challenge: %w", err)
	}

	observability.LoggerFor(ctx, s.logger).Info(
		"passkey_login_begin",
		zap.String("challenge_id", nodeID),
		zap.Int("allowed_credentials", len(allowedIDs)),
	)
	return optionsJSON, nodeID, nil
}

// ── CompletePasskeyLogin ───────────────────────────────────────────────

// CompletePasskeyLogin verifies the assertion response and issues tokens.
func (s *AuthService) CompletePasskeyLogin(ctx context.Context, challengeID, credentialJSON, ipAddr, userAgent string) (*LoginResult, error) {
	ctx, err := s.activeProjectPolicyContext(ctx)
	if err != nil {
		return nil, err
	}
	if challengeID == "" || credentialJSON == "" {
		return nil, fmt.Errorf("%w: challenge_id and credential_json are required", ErrInvalidArgument)
	}

	relyingParty, err := s.passkeysFor(ctx)
	if err != nil {
		return nil, err
	}

	challenge, err := s.repo(ctx).GetPasskeyChallenge(ctx, challengeID)
	if err != nil {
		return nil, err
	}
	if challenge == nil {
		return nil, fmt.Errorf("%w: invalid or expired challenge", ErrUnauthenticated)
	}
	if challenge.ChallengeType != "authentication" {
		return nil, fmt.Errorf("%w: challenge is not an authentication challenge", ErrInvalidArgument)
	}
	if challenge.Action != "" {
		return nil, fmt.Errorf("%w: challenge is for reauthentication", ErrUnauthenticated)
	}
	if challenge.ExpiresAt < s.nowMs() {
		_ = s.repo(ctx).DeletePasskeyChallenge(ctx, challenge.NodeID)
		return nil, fmt.Errorf("%w: challenge expired", ErrUnauthenticated)
	}

	credID, err := passkeys.ExtractCredentialID(credentialJSON)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid credential_json: %w", ErrInvalidArgument, err)
	}

	cred, err := s.repo(ctx).GetPasskeyCredentialByCredID(ctx, credID)
	if err != nil {
		return nil, err
	}
	if cred == nil {
		return nil, fmt.Errorf("%w: unknown credential", ErrUnauthenticated)
	}
	if cred.UserID == "" {
		return nil, errors.New("credential missing user_id")
	}
	if cred.SignCount > int64(math.MaxUint32) {
		return nil, errors.New("credential sign_count overflows WebAuthn counter")
	}

	newSignCount, userVerified, err := relyingParty.CompleteAuthenticationWithUserVerification(
		credentialJSON,
		challenge.Challenge,
		cred.PublicKey,
		uint32(cred.SignCount), // #nosec G115 -- bounds checked above.
		cred.CredentialID,
		cred.UserID,
		cred.BackupEligible,
		cred.BackupState,
	)
	if err != nil {
		observability.LoggerFor(ctx, s.logger).Warn(
			"passkey_login_verify_failed",
			zap.String("user_id", cred.UserID),
			zap.String("credential_id", credID),
			zap.Error(err),
		)
		return nil, fmt.Errorf("%w: passkey verification failed", ErrUnauthenticated)
	}

	// Update sign count.
	now := s.nowMs()
	_ = s.repo(ctx).UpdatePasskeyCredential(ctx, cred.NodeID, map[string]any{
		"sign_count":   int64(newSignCount),
		"last_used_at": now,
	})

	// Single-use challenge.
	_ = s.repo(ctx).DeletePasskeyChallenge(ctx, challenge.NodeID)

	user, err := s.repo(ctx).GetUser(ctx, cred.UserID)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, fmt.Errorf("%w: user not found", ErrNotFound)
	}

	// Enforce account status + lockout before issuing tokens. Without
	// this, an account locked by failed-password attempts would still
	// be loginable via passkey, defeating the lockout entirely.
	if ctx, err = s.activeProjectPolicyContext(ctx); err != nil {
		return nil, err
	}
	if err := s.checkAccountStatus(ctx, user, ipAddr, userAgent, sessionGateSignIn); err != nil {
		return nil, err
	}

	// A valid assertion proves credential possession, but a closed/allowlist
	// project must still refuse a non-member — otherwise a passkey enrolled
	// before the project was restricted would keep working. user.Email is the
	// DB-persisted (canonical) account email; wrap once (idempotent, self-heals).
	if err := s.enforceAccountAccessLogin(ctx, user); err != nil {
		return nil, err
	}

	// Consult the tenant's LoginPolicy before issuing tokens. A passkey is a
	// distinct authentication method, so a tenant that disallows it via its
	// AllowedMethods allow-list — or one that requires SSO — must be honoured
	// here too, otherwise the policy could be bypassed by enrolling and using
	// a passkey. A passkey is itself a strong factor, so it satisfies a
	// Require2FA policy on its own and never yields a second-factor decision.
	if _, err := s.enforceLoginPolicy(ctx, user.Email, LoginMethodPasskey); err != nil {
		return nil, err
	}

	accessToken, refreshToken, err := s.issueTokens(ctx, user, ipAddr, userAgent, credentialEnrollment{Trusted: cred.ReauthenticationEligible && userVerified, PasskeyID: cred.CredentialID, SecondFactor: userVerified})
	if err != nil {
		return nil, err
	}

	observability.LoggerFor(ctx, s.logger).Info(
		"passkey_login_success",
		zap.String("user_id", user.ID),
		zap.String("credential_id", credID),
	)

	s.audit.Log(
		ctx, audit.EventPasskeyUsed,
		audit.WithActor(user.ID), audit.WithIP(ipAddr), audit.WithUserAgent(userAgent),
		audit.WithSuccess(true),
		audit.WithDetails(map[string]any{"credential_id": credID}),
	)
	s.audit.Log(
		ctx, audit.EventLoginSuccess,
		audit.WithActor(user.ID), audit.WithIP(ipAddr), audit.WithUserAgent(userAgent),
		audit.WithSuccess(true),
		audit.WithDetails(map[string]any{"method": "passkey"}),
	)

	return &LoginResult{
		User:         user,
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		ExpiresIn:    s.accessTokenExpiresIn(ctx, user),
	}, nil
}

// ���─ helpers ────────────────────────────────────────────────────────────

func coalesce(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// withdrawPasskeyIfAddressProven deletes the passkey this registration just
// stored when the account's address, unproven when the registration began,
// is proven now: see withdrawIfAddressProven. Only that credential goes; the
// passkeys registered before it are the proof's to void or keep, and a
// verification link keeps them.
func (s *AuthService) withdrawPasskeyIfAddressProven(ctx context.Context, userID, credentialID string) error {
	withdrawn, err := s.withdrawIfAddressProven(ctx, userID, attachedCredential{
		kind:    "passkey",
		refusal: "the passkey could not be registered",
		fields:  []zap.Field{zap.String("credential_id", credentialID)},
		withdraw: func(ctx context.Context) error {
			return s.repo(ctx).DeletePasskeyCredential(ctx, userID, credentialID)
		},
	})
	if err != nil || !withdrawn {
		return err
	}
	s.audit.Log(
		ctx, audit.EventPasskeyAdded,
		audit.WithActor(userID),
		audit.WithSuccess(false),
		audit.WithDetails(map[string]any{
			"credential_id": credentialID,
			"reason":        "address_proven_while_registering",
		}),
	)
	return fmt.Errorf("%w: the account's address was proven while registering; sign in again", ErrUnauthenticated)
}

// passkeysFor returns the WebAuthn relying-party instance for the request in
// ctx. Every project belongs to a different party, so which relying party its
// passkeys are registered under is the project's own to say:
//
//  1. a project that chose the host default (passkey.source host_default), and
//     a request that resolved to no project, use the host's: the
//     GATEWAY_PASSKEY_RELYING_PARTIES entry for the request's host, since one
//     server may serve several products each on its own domain, else
//     GATEWAY_PASSKEY_* when GATEWAY_PASSKEY_RELYING_PARTIES is unset. A host
//     with no entry gets ErrPasskeysUnavailable: it never receives another
//     product's RP-ID. The project's rp_name, a display name, still applies.
//  2. a project with passkey.source none has no passkeys, whatever else its
//     passkey block holds.
//  3. any other project uses its own passkey block, whose rp_id must be a
//     registrable parent of one of its verified auth domains and no
//     relying party the host or another project stands on
//     (checkOwnRelyingParty, ProjectScope.PasskeyRPIDShared), or has no
//     passkeys at all. It never inherits a value from the host or another
//     project.
func (s *AuthService) passkeysFor(ctx context.Context) (*passkeys.WebAuthnService, error) {
	scope := ProjectScopeFromContext(ctx)
	if scope == nil || scope.Passkey.usesHostRelyingParty() {
		return s.hostPasskeys(ctx, scope)
	}
	block := scope.Passkey
	if block.hasNoPasskeys() {
		s.logPasskeysUnavailable(ctx, scope, errors.New("passkey.source is none"))
		return nil, ErrPasskeysUnavailable
	}
	if err := block.checkOwnRelyingParty(scope.AuthDomains, s.cfg.PasskeyHostRPIDs()); err != nil {
		s.logPasskeysUnavailable(ctx, scope, err)
		return nil, ErrPasskeysUnavailable
	}
	if scope.PasskeyRPIDShared {
		s.logPasskeysUnavailable(ctx, scope, errPasskeyRPIDSharedWithProject)
		return nil, ErrPasskeysUnavailable
	}
	built, err := s.relyingParty(passkeys.Config{
		RPID:   block.RPID,
		RPName: coalesce(block.RPName, block.RPID),
		Origin: block.Origin,
	})
	if err != nil {
		s.logPasskeysUnavailable(ctx, scope, err)
		return nil, ErrPasskeysUnavailable
	}
	return built, nil
}

// hostPasskeys is the host's relying party for a request, with the project's
// display name when it set one.
func (s *AuthService) hostPasskeys(ctx context.Context, scope *ProjectScope) (*passkeys.WebAuthnService, error) {
	rpName := s.cfg.PasskeyRPName
	if scope != nil && scope.Passkey.RPName != "" {
		rpName = scope.Passkey.RPName
	}
	if s.cfg.PasskeyRelyingPartiesConfigured() {
		party, ok := s.cfg.PasskeyRelyingPartyForHost(RequestHostFromContext(ctx))
		if !ok {
			s.logPasskeysUnavailable(ctx, scope, errors.New("the host has no relying party for this request's host"))
			return nil, ErrPasskeysUnavailable
		}
		return s.relyingParty(passkeys.Config{
			RPID:              party.RPID,
			RPName:            coalesce(party.RPName, rpName),
			Origin:            party.Origins[0],
			AdditionalOrigins: party.Origins[1:],
		})
	}
	if rpName == s.cfg.PasskeyRPName {
		return s.passkeys, nil
	}
	return s.relyingParty(passkeys.Config{RPID: s.cfg.PasskeyRPID, RPName: rpName, Origin: s.cfg.PasskeyOrigin})
}

// logPasskeysUnavailable records why a request's project has no passkeys,
// since only the client sees the refusal. A project that never set a relying
// party is in a normal state, and any caller can repeat the call, so that one
// is logged at debug; a block or table entry the operator or owner wrote and
// that does not hold is a fault worth a warning. The host is client-supplied,
// so it is bounded.
func (s *AuthService) logPasskeysUnavailable(ctx context.Context, scope *ProjectScope, reason error) {
	projectID := ""
	if scope != nil {
		projectID = scope.ProjectID
	}
	host := RequestHostFromContext(ctx)
	if len(host) > origin.MaxDNSNameLen {
		host = host[:origin.MaxDNSNameLen]
	}
	level := zap.WarnLevel
	if scope != nil && !scope.Passkey.usesHostRelyingParty() && (scope.Passkey.hasNoPasskeys() || !scope.Passkey.hasOwnRelyingParty()) {
		level = zap.DebugLevel
	}
	if entry := s.logger.Check(level, "passkey_relying_party_unavailable"); entry != nil {
		entry.Write(
			zap.String("host", host),
			zap.String("project_id", projectID),
			zap.Error(reason),
			zap.String("hint", "give the project a passkey block with an rp_id on one of its verified auth domains and an origin, or set passkey.source to host_default and add its host to GATEWAY_PASSKEY_RELYING_PARTIES"))
	}
}

// relyingParty returns the memoised WebAuthn instance for cfg.
func (s *AuthService) relyingParty(cfg passkeys.Config) (*passkeys.WebAuthnService, error) {
	key := strings.Join(append([]string{cfg.RPID, cfg.RPName, cfg.Origin}, cfg.AdditionalOrigins...), "\x00")

	s.passkeyRPCacheMu.RLock()
	wa := s.passkeyRPCache[key]
	s.passkeyRPCacheMu.RUnlock()
	if wa != nil {
		return wa, nil
	}

	built, err := passkeys.NewWebAuthnService(cfg)
	if err != nil {
		return nil, err
	}

	s.passkeyRPCacheMu.Lock()
	defer s.passkeyRPCacheMu.Unlock()
	if s.passkeyRPCache == nil {
		s.passkeyRPCache = map[string]*passkeys.WebAuthnService{}
	}
	if existing := s.passkeyRPCache[key]; existing != nil {
		return existing, nil
	}
	s.passkeyRPCache[key] = built
	return built, nil
}
