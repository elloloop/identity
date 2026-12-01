package service

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"time"

	"github.com/elloloop/identity/pkg/audit"
	jwtpkg "github.com/elloloop/identity/pkg/jwt"
)

// OIDCEndSessionPurpose is the purpose of the ticket a sign-out confirmation
// page posts back: it names the session to end, its human and the client,
// and lasts OIDCEndSessionConfirmationLifetime.
const OIDCEndSessionPurpose = "oidc_end_session" // #nosec G101 -- a claim value naming the ticket's purpose, not a credential.

// OIDCEndSessionConfirmationLifetime is how long a sign-out confirmation
// page may wait for the human's answer.
const OIDCEndSessionConfirmationLifetime = 5 * time.Minute

// OIDCEndSession is an RP-Initiated Logout request.
type OIDCEndSession struct {
	IDTokenHint           string
	ClientID              string
	PostLogoutRedirectURI string
	State                 string
}

// OIDCEndSessionResult is what an RP-Initiated Logout request is answered
// with: where to send the browser, or, when the human must confirm first,
// the confirmation to show.
type OIDCEndSessionResult struct {
	Redirect string
	Confirm  *OIDCEndSessionConfirmation
}

// OIDCEndSessionConfirmation is a sign-out the human confirms: the ticket
// the confirmation page posts back, and what the page shows and carries.
type OIDCEndSessionConfirmation struct {
	Ticket                string
	ClientID              string
	ClientName            string
	PostLogoutRedirectURI string
	State                 string
}

// EndSession answers an RP-Initiated Logout request. It ends the session an
// id_token_hint names at once only when the hint is this issuer's, names a
// session the store still holds for its subject, and was issued within that
// session's absolute limit: a hint any older could have been kept to sign
// someone out by a link. A valid hint for a live session that is older asks
// the human to confirm, on a page whose form posts back a ticket only this
// service can mint, and nothing ends until it does. A request with no hint,
// or whose session has already ended, ends nothing. The browser goes to the
// post_logout_redirect_uri, with state, only when it is exactly one the
// client registered; otherwise to the signed-out page.
func (s *OIDCProviderService) EndSession(ctx context.Context, req OIDCEndSession) (*OIDCEndSessionResult, error) {
	issuer, err := s.Issuer(ctx)
	if err != nil {
		return nil, err
	}
	clientID := req.ClientID
	if req.IDTokenHint == "" {
		redirect, err := s.postLogoutTarget(ctx, clientID, req.PostLogoutRedirectURI, req.State)
		return &OIDCEndSessionResult{Redirect: redirect}, err
	}
	hint, err := jwtpkg.VerifyIDTokenHint(req.IDTokenHint, s.auth.signer, issuer)
	if err != nil || (clientID != "" && clientID != hint.Audience) {
		return nil, fmt.Errorf("%w: id_token_hint", ErrInvalidArgument)
	}
	clientID = hint.Audience
	user, live, err := s.liveSession(ctx, hint.Subject, hint.SessionID)
	if err != nil {
		return nil, err
	}
	if live && !s.hintIsRecent(ctx, user, hint.IssuedAtSec) {
		return s.confirmation(ctx, issuer, hint, req)
	}
	if live {
		s.endSession(ctx, hint.Subject, hint.SessionID, clientID)
	}
	redirect, err := s.postLogoutTarget(ctx, clientID, req.PostLogoutRedirectURI, req.State)
	return &OIDCEndSessionResult{Redirect: redirect}, err
}

// ConfirmEndSession ends the session a confirmation ticket names, when the
// human confirmed on the page that carried it, and returns where to send
// the browser. clientID, postLogoutRedirectURI and state come back from the
// page's form; the ticket fixes the client, and the redirect is still held
// to the client's registered list.
func (s *OIDCProviderService) ConfirmEndSession(ctx context.Context, ticket, clientID, postLogoutRedirectURI, state string) (string, error) {
	issuer, err := s.Issuer(ctx)
	if err != nil {
		return "", err
	}
	claims, err := jwtpkg.VerifyPurposeToken(ticket, s.auth.signer, "", "", false, OIDCEndSessionPurpose)
	if err != nil || claims.Issuer != issuer || len(claims.Audience) != 1 || claims.Audience[0] != clientID || claims.SID == "" {
		return "", fmt.Errorf("%w: sign-out confirmation", ErrInvalidArgument)
	}
	if _, live, err := s.liveSession(ctx, claims.Sub, claims.SID); err != nil {
		return "", err
	} else if live {
		s.endSession(ctx, claims.Sub, claims.SID, clientID)
	}
	return s.postLogoutTarget(ctx, clientID, postLogoutRedirectURI, state)
}

// liveSession reads userID and reports whether the store still holds sid as
// one of userID's sessions.
func (s *OIDCProviderService) liveSession(ctx context.Context, userID, sid string) (*User, bool, error) {
	accounts := s.base.WithProject(s.auth.projectID(ctx))
	session, err := accounts.GetSessionBySid(ctx, sid)
	if err != nil {
		return nil, false, err
	}
	if session == nil || session.UserID != userID || session.RevokedAtMs != 0 {
		return nil, false, nil
	}
	user, err := accounts.GetUser(ctx, userID)
	if err != nil {
		return nil, false, err
	}
	return user, user != nil, nil
}

// hintIsRecent reports whether a hint issued at issuedAtSec is within the
// absolute limit of the human's sessions: the refresh-token lifetime, or the
// governing login policy's absolute timeout when that is shorter. A policy
// that cannot be read counts as no hint being recent, so the human is asked.
func (s *OIDCProviderService) hintIsRecent(ctx context.Context, user *User, issuedAtSec int64) bool {
	limit := s.auth.cfg.RefreshExpiry()
	_, policy, err := s.auth.governance.resolvePolicy(ctx, s.auth.projectID(ctx), s.auth.logger, user.Email)
	if err != nil {
		return false
	}
	if policy != nil && policy.SessionAbsoluteTimeoutSeconds > 0 {
		limit = min(limit, time.Duration(policy.SessionAbsoluteTimeoutSeconds)*time.Second)
	}
	return signedInWithin(time.UnixMilli(s.auth.nowMs()), issuedAtSec, limit)
}

// confirmation is the sign-out the human must confirm: a ticket naming the
// session, its human and the client, signed by this service and short-lived.
func (s *OIDCProviderService) confirmation(ctx context.Context, issuer string, hint *jwtpkg.IDTokenHint, req OIDCEndSession) (*OIDCEndSessionResult, error) {
	now := time.UnixMilli(s.auth.nowMs())
	ticket, err := s.auth.signer.SignClaims(ctx, map[string]any{
		"iss": issuer, "sub": hint.Subject, "sid": hint.SessionID, "aud": []string{hint.Audience},
		"purpose": OIDCEndSessionPurpose, "iat": now.Unix(), "exp": now.Add(OIDCEndSessionConfirmationLifetime).Unix(),
	})
	if err != nil {
		return nil, err
	}
	name := ""
	if store, err := s.store(ctx); err == nil {
		if client, err := store.GetOIDCClient(ctx, hint.Audience); err == nil && client != nil {
			name = client.Name
		}
	}
	return &OIDCEndSessionResult{Confirm: &OIDCEndSessionConfirmation{
		Ticket: ticket, ClientID: hint.Audience, ClientName: name,
		PostLogoutRedirectURI: req.PostLogoutRedirectURI, State: req.State,
	}}, nil
}

func (s *OIDCProviderService) endSession(ctx context.Context, userID, sid, clientID string) {
	s.auth.revokeSessionIfModeSession(ctx, sid, userID, "oidc_end_session")
	s.auth.audit.Log(ctx, audit.EventOIDCSessionEnded, audit.WithActor(userID), audit.WithTarget(userID), audit.WithSuccess(true),
		audit.WithDetails(map[string]any{"client_id": clientID}))
}

// postLogoutTarget is postLogoutRedirectURI with state, when it is exactly
// one the client registered, and the signed-out page otherwise: an
// RP-Initiated Logout never sends a browser anywhere else.
func (s *OIDCProviderService) postLogoutTarget(ctx context.Context, clientID, postLogoutRedirectURI, state string) (string, error) {
	origin, err := s.Origin(ctx)
	if err != nil {
		return "", err
	}
	signedOut := origin + OIDCSignedOutPagePath
	if postLogoutRedirectURI == "" || !validOIDCClientID(clientID) {
		return signedOut, nil
	}
	store, err := s.store(ctx)
	if err != nil {
		return "", err
	}
	client, err := store.GetOIDCClient(ctx, clientID)
	if err != nil {
		return "", err
	}
	if client == nil || client.Disabled || !slices.Contains(client.PostLogoutRedirectURIs, postLogoutRedirectURI) {
		return signedOut, nil
	}
	target, err := url.Parse(postLogoutRedirectURI)
	if err != nil {
		return "", fmt.Errorf("%w: a registered post-logout redirect does not parse", ErrInvalidArgument)
	}
	if state != "" {
		params := target.Query()
		params.Set("state", state)
		target.RawQuery = params.Encode()
	}
	return target.String(), nil
}
