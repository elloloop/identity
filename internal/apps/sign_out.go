package apps

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/url"
	"slices"
	"time"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/jwt"
)

// How long a page that asks "sign out?" waits, and how new an id token must be to sign somebody out without asking.
const (
	signOutAskedMs = 5 * 60 * 1000
	signOutAtOnce  = 5 * 60
)

// SignOut is an app's request to sign somebody out, as a browser brought it.
type SignOut struct {
	IDTokenHint string
	ClientID    string
	ReturnTo    string
	State       string
}

// SignOutAnswer is where the browser goes, or what to ask the person first.
type SignOutAnswer struct {
	Redirect string
	Ask      *SignOutAsk
}

// SignOutAsk is a sign-out that the person confirms. Browser is a secret that only the browser the page is shown in
// gets, as a cookie. It is never put in the page.
type SignOutAsk struct {
	Ticket   string
	Browser  string
	ClientID string
	// ClientName is empty for a company's app.
	ClientName string
	ReturnTo   string
	State      string
}

// SignOutConfirmed is that page's form, with the secret the browser sent beside it.
type SignOutConfirmed struct {
	Ticket   string
	Browser  string
	ClientID string
	ReturnTo string
	State    string
}

// SignOut answers an app that signs somebody out. Who that is it says with an id token it was given, which may be past
// its end. One that names nobody who is inside signs nobody out, and the browser goes on all the same.
func (s *Service) SignOut(ctx context.Context, req SignOut) (SignOutAnswer, error) {
	if _, err := s.serving(ctx); err != nil {
		return SignOutAnswer{}, err
	}
	if err := checkSignOut(req.ReturnTo, req.State); err != nil {
		return SignOutAnswer{}, err
	}
	if req.IDTokenHint == "" {
		return s.goesBack(ctx, req.ClientID, req, false)
	}
	issuer, err := s.Issuer(ctx)
	if err != nil {
		return SignOutAnswer{}, err
	}
	hint, err := jwt.VerifyIDTokenHint(req.IDTokenHint, s.d.Signer, issuer)
	if err != nil || req.ClientID != "" && req.ClientID != hint.Audience {
		return SignOutAnswer{}, badSignOut("the id token is not one that this app was given here")
	}
	session, app, err := s.insideOf(ctx, hint.SessionID, hint.Audience, hint.Subject)
	if err != nil {
		return SignOutAnswer{}, err
	}
	if session == nil {
		return s.goesBack(ctx, hint.Audience, req, false)
	}
	if s.now()/1000-hint.IssuedAtSec > signOutAtOnce {
		// Somebody else may have kept the token and put it in a link, which would sign a person out unasked.
		ask, err := s.askFirst(ctx, *session, app, req)
		if err != nil {
			return SignOutAnswer{}, err
		}
		return SignOutAnswer{Ask: ask}, nil
	}
	if err := s.leaves(ctx, *session, app); err != nil {
		return SignOutAnswer{}, err
	}
	return s.goesBack(ctx, hint.Audience, req, true)
}

// checkSignOut holds what a browser brought to its bounds, before any of it is put anywhere.
func checkSignOut(returnTo, state string) error {
	if len(returnTo) > maxURIBytes {
		return badSignOut("post_logout_redirect_uri is too long")
	}
	if len(state) > maxStateBytes {
		return badState("state is too long")
	}
	return nil
}

// badSignOut refuses a request to sign out that is none, without repeating what was sent.
func badSignOut(say string) error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.AppRequestUnknown, say)
}

// goesBack answers a request to sign out that has nothing more to do. wasIn says that somebody was inside until now.
func (s *Service) goesBack(ctx context.Context, clientID string, req SignOut, wasIn bool) (SignOutAnswer, error) {
	next, err := s.returnTo(ctx, clientID, req.ReturnTo, req.State, wasIn)
	if err != nil {
		return SignOutAnswer{}, err
	}
	return SignOutAnswer{Redirect: next}, nil
}

// insideOf returns the app session that somebody signs out of, and its app. The session is nil where it is over, or is
// not this person's.
func (s *Service) insideOf(ctx context.Context, sessionID, clientID, userID string) (*identity.AppSession, *Registered, error) {
	session, err := s.liveSession(ctx, sessionID, clientID)
	if err != nil {
		return nil, nil, err
	}
	if session == nil || session.UserID != userID {
		return nil, nil, nil
	}
	app, err := s.registered(ctx, clientID)
	if err != nil {
		return nil, nil, err
	}
	if app == nil { // Its sessions end with it, in the same transaction.
		return nil, nil, nil
	}
	return session, app, nil
}

// askFirst makes what the page that asks "sign out?" needs.
func (s *Service) askFirst(ctx context.Context, session identity.AppSession, app *Registered, req SignOut) (*SignOutAsk, error) {
	endpoint, err := s.onOrigin(ctx, EndSessionPath)
	if err != nil {
		return nil, err
	}
	browser, now := rand.Text(), s.now()
	ticket, err := s.d.Signer.SignOIDCLogoutTicket(ctx, jwt.OIDCLogoutTicket{
		Endpoint: endpoint, ClientID: app.Client.ID, UserID: session.UserID, SessionID: session.ID,
		Browser: digest(browser), IssuedAt: time.UnixMilli(now), ExpiresAt: time.UnixMilli(now + signOutAskedMs),
	})
	if err != nil {
		return nil, fmt.Errorf("signing what the page that asks about a sign-out carries: %w", err)
	}
	ask := &SignOutAsk{Ticket: ticket, Browser: browser, ClientID: app.Client.ID, ReturnTo: req.ReturnTo, State: req.State}
	if app.App.TenantID == "" {
		// The page may be in front of somebody else, who must not read what a company typed.
		ask.ClientName = app.Client.Name
	}
	return ask, nil
}

// ConfirmSignOut signs out somebody who said yes on the page, and returns where the browser goes. To say it twice is
// fine.
func (s *Service) ConfirmSignOut(ctx context.Context, req SignOutConfirmed) (string, error) {
	if _, err := s.serving(ctx); err != nil {
		return "", err
	}
	if err := checkSignOut(req.ReturnTo, req.State); err != nil {
		return "", err
	}
	const say = "this page is too old, or was opened in another browser; sign out from the app again"
	if req.Browser == "" {
		return "", badSignOut(say)
	}
	endpoint, err := s.onOrigin(ctx, EndSessionPath)
	if err != nil {
		return "", err
	}
	userID, sessionID, err := jwt.VerifyOIDCLogoutTicket(req.Ticket, s.d.Signer, endpoint, req.ClientID, digest(req.Browser))
	if err != nil {
		return "", badSignOut(say)
	}
	session, app, err := s.insideOf(ctx, sessionID, req.ClientID, userID)
	if err != nil {
		return "", err
	}
	if session != nil {
		if err := s.leaves(ctx, *session, app); err != nil {
			return "", err
		}
	}
	return s.returnTo(ctx, req.ClientID, req.ReturnTo, req.State, true)
}

// leaves ends what somebody ends by signing out in an app. In a company's app that is this app session alone: a
// company has no say over the rest of somebody's login. In an app of the project it is their session, with every app
// it opened.
func (s *Service) leaves(ctx context.Context, session identity.AppSession, app *Registered) error {
	if app.App.TenantID != "" {
		_, err := s.shut(ctx, store.AppSessionsOf{ClientID: session.ClientID, SID: session.SID}, EndedSignedOut)
		return err
	}
	if err := s.d.Ending.Session(ctx, session.SID, identity.End{Why: EndedSignedOut, By: session.UserID}); err != nil {
		return fmt.Errorf("signing somebody out from an app: %w", err)
	}
	return nil
}

// returnTo returns where a browser goes after a sign-out: an address the app registered for it, or the signed-out page.
// It says nothing about why it is the page.
//
// A company's app gets a browser back only where somebody was inside it until now. Without that, whoever adds one has a
// link on this service's address that leads anybody to a page of theirs.
func (s *Service) returnTo(ctx context.Context, clientID, address, state string, wasIn bool) (string, error) {
	signedOut, err := s.onOrigin(ctx, SignedOutPath)
	if err != nil {
		return "", err
	}
	if address == "" || !goodClientID(clientID) {
		return signedOut, nil
	}
	app, err := s.registered(ctx, clientID)
	if err != nil {
		return "", err
	}
	if app == nil || app.Client.Disabled || !slices.Contains(app.Client.PostLogoutRedirectURIs, address) ||
		app.App.TenantID != "" && !wasIn {
		return signedOut, nil
	}
	if state == "" {
		return address, nil
	}
	next, err := withQuery(address, url.Values{"state": {state}})
	if err != nil {
		return "", fmt.Errorf("adding the state to an address of an app: %w", err)
	}
	return next, nil
}
