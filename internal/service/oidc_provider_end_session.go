package service

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/url"
	"slices"
	"time"

	"github.com/elloloop/identity/pkg/audit"
	jwtpkg "github.com/elloloop/identity/pkg/jwt"
)

// OIDCEndSessionConfirmationLifetime is how long a sign-out confirmation
// page may wait for the human's answer.
const OIDCEndSessionConfirmationLifetime = 5 * time.Minute

// Only a recently issued hint can end a session without an explicit confirmation.
const oidcImmediateLogoutLifetime = 5 * time.Minute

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
// the confirmation page posts back, what the page shows and carries, and
// Browser, the secret the page's browser alone is given to hold (as a
// cookie) and must present with the ticket. Browser is never put in the page.
type OIDCEndSessionConfirmation struct {
	Ticket                string
	Browser               string
	ClientID              string
	ClientName            string
	PostLogoutRedirectURI string
	State                 string
}

// OIDCEndSessionConfirm is the confirmation page's POST: the ticket and the
// values its form carried back, and the browser secret the browser
// presented beside them.
type OIDCEndSessionConfirm struct {
	Ticket                string
	Browser               string
	ClientID              string
	PostLogoutRedirectURI string
	State                 string
}

// boundEchoedLogoutValues refuses a post_logout_redirect_uri or state longer
// than the provider bounds, before either is put in a page or a redirect.
// The refusal does not repeat them.
func boundEchoedLogoutValues(postLogoutRedirectURI, state string) error {
	if len(postLogoutRedirectURI) > maxOAuthURIBytes {
		return fmt.Errorf("%w: post_logout_redirect_uri is too long", ErrInvalidArgument)
	}
	if len(state) > maxOIDCStateBytes {
		return fmt.Errorf("%w: state is too long", ErrInvalidArgument)
	}
	return nil
}

// EndSession answers an RP-Initiated Logout request. It ends the session an
// id_token_hint names at once only when the hint is this issuer's, names a
// session the store still holds for its subject, and was issued within that
// session's absolute limit and the immediate logout window. An older hint
// could sign someone out by a link, so on its own it ends nothing: the
// human is asked to confirm, on a page whose form posts back a ticket only
// this service mints, bound to the browser that was shown the page. A
// request with no hint, or whose session has already ended, ends nothing.
// The browser goes to the post_logout_redirect_uri, with state, only when it
// is exactly one the client registered; otherwise to the signed-out page.
func (s *OIDCProviderService) EndSession(ctx context.Context, req OIDCEndSession) (*OIDCEndSessionResult, error) {
	issuer, err := s.Issuer(ctx)
	if err != nil {
		return nil, err
	}
	if err := boundEchoedLogoutValues(req.PostLogoutRedirectURI, req.State); err != nil {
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
// browser that was shown the page posts the ticket with the secret it was
// given beside it, and returns where to send the browser. The client id,
// redirect and state come back from the page's form; the ticket fixes the
// client, and the redirect is still held to the client's registered list.
func (s *OIDCProviderService) ConfirmEndSession(ctx context.Context, req OIDCEndSessionConfirm) (string, error) {
	issuer, err := s.Issuer(ctx)
	if err != nil {
		return "", err
	}
	if err := boundEchoedLogoutValues(req.PostLogoutRedirectURI, req.State); err != nil {
		return "", err
	}
	if req.Browser == "" {
		return "", fmt.Errorf("%w: sign-out confirmation from another browser", ErrInvalidArgument)
	}
	userID, sid, err := jwtpkg.VerifyOIDCLogoutTicket(req.Ticket, s.auth.signer, issuer+"/end-session", req.ClientID, oidcDigest(req.Browser))
	if err != nil {
		return "", fmt.Errorf("%w: sign-out confirmation", ErrInvalidArgument)
	}
	if _, live, err := s.liveSession(ctx, userID, sid); err != nil {
		return "", err
	} else if live {
		s.endSession(ctx, userID, sid, req.ClientID)
	}
	return s.postLogoutTarget(ctx, req.ClientID, req.PostLogoutRedirectURI, req.State)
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
// short immediate logout window and both the session and policy lifetimes. A policy
// that cannot be read counts as no hint being recent, so the human is asked.
func (s *OIDCProviderService) hintIsRecent(ctx context.Context, user *User, issuedAtSec int64) bool {
	limit := min(oidcImmediateLogoutLifetime, s.auth.authPolicy(ctx).RefreshExpiry())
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
// session, its human, the client and the digest of a fresh browser secret,
// signed by this service and short-lived. The secret goes to the browser
// shown the page and nowhere else, so the ticket confirms in that browser
// alone.
func (s *OIDCProviderService) confirmation(ctx context.Context, issuer string, hint *jwtpkg.IDTokenHint, req OIDCEndSession) (*OIDCEndSessionResult, error) {
	now := time.UnixMilli(s.auth.nowMs())
	browser := rand.Text()
	ticket, err := s.logoutSigner.SignOIDCLogoutTicket(ctx, jwtpkg.OIDCLogoutTicket{
		Endpoint: issuer + "/end-session", ClientID: hint.Audience, UserID: hint.Subject,
		SessionID: hint.SessionID, Browser: oidcDigest(browser), IssuedAt: now, ExpiresAt: now.Add(OIDCEndSessionConfirmationLifetime),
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
		Ticket: ticket, Browser: browser, ClientID: hint.Audience, ClientName: name,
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
