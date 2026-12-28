package apps

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// accessPrefix marks an access token. It is a random word and not a signed one, so that it stops the moment the row it
// is kept in does.
const accessPrefix = "oidca_"

// Issued is what an app gets for a code or a renewal token.
type Issued struct {
	AccessToken string
	IDToken     string
	// RenewalToken is empty for an app that is told or that asks.
	RenewalToken string
	Scope        string
	ExpiresIn    int64
}

// errCodeCameTwice rolls back the trade of a code that another trade used first. The caller of Redeem never sees it.
var errCodeCameTwice = errors.New("apps: a code came twice")

// Redeem trades a code for tokens. app is the one that called, known by AppClient or, for a public one, by its id.
//
// A code that is refused stays unspent for the app it belongs to. One that comes twice has leaked, whoever sent it, and
// ends all that it gave.
//
// It must not run inside a caller's transaction: a code that comes twice is refused with an error, and what it ended
// stays ended.
func (s *Service) Redeem(ctx context.Context, app *Registered, code, redirectURI, verifier string) (Issued, error) {
	provider, err := s.serving(ctx)
	if err != nil {
		return Issued{}, err
	}
	if !drawn(code, codePrefix) {
		return Issued{}, notValid("code")
	}
	row, err := s.d.Requests.ByCode(ctx, digest(code))
	if err != nil {
		return Issued{}, fmt.Errorf("reading the request of a code: %w", err)
	}
	if row == nil {
		return Issued{}, notValid("code")
	}
	if row.CodeUsedAtMs != 0 {
		return Issued{}, s.codeCameTwice(ctx, row)
	}
	if !trades(app, row, redirectURI, verifier, s.now()) {
		return Issued{}, notValid("code")
	}

	what, err := s.prepare(ctx, app, provider, row)
	if err != nil {
		return Issued{}, err
	}
	if what == nil {
		return Issued{}, notValid("code")
	}
	what.First = true
	// The key may be kept outside of this service, so it signs before the transaction. One that fails spends no code.
	issued, err := s.issue(ctx, *what)
	if err != nil {
		return Issued{}, err
	}
	issued.RenewalToken, err = s.spend(ctx, *what)
	if errors.Is(err, errCodeCameTwice) {
		return Issued{}, s.codeCameTwice(ctx, row)
	}
	if err != nil {
		return Issued{}, err
	}
	observability.LoggerFor(ctx, s.d.Log).Info("app tokens issued", refusal.ProjectID(row.ProjectID),
		refusal.UserID(what.Session.UserID), zap.String("client_id", row.ClientID))
	return issued, nil
}

// notValid is the one answer to a code or an access token that gets nothing. It does not say why, as whoever shows one
// may not be whom it was given to.
func notValid(what string) *identity.Refusal {
	return identity.Refuse(connect.CodeUnauthenticated, refusal.AppSessionEnded, "this "+what+" is not valid")
}

// drawn says whether something is a code or an access token by its shape: the prefix, and two of rand.Text after it.
func drawn(token, prefix string) bool {
	return strings.HasPrefix(token, prefix) && len(token) == len(prefix)+renewalSecretLen
}

// trades says whether a code that was not used yet is one this app may trade, as it asks now.
//
// A gate trades one like any app that speaks OpenID Connect, for the tool it stands before. An app that speaks SAML is
// answered with a page, and has no code to show here.
//
// It does not ask whether the app is as it was when the code was given. A change of the app ends the app session, and a
// new secret puts nobody out.
func trades(app *Registered, row *store.OIDCRequest, redirectURI, verifier string, nowMs int64) bool {
	return app.App.Kind != KindSAML && !app.Client.Disabled && row.ClientID == app.Client.ID &&
		row.Status == store.RequestApproved && row.RevokedAtMs == 0 && row.CodeExpiresAtMs > nowMs &&
		row.RedirectURI == redirectURI && verified(row.Challenge, verifier)
}

// liveSession returns an app session that goes on, or nil for one that ended, ran out, never was or is another app's.
func (s *Service) liveSession(ctx context.Context, id, clientID string) (*identity.AppSession, error) {
	row, err := s.d.Openings.Get(ctx, id, clientID)
	if err != nil {
		return nil, fmt.Errorf("reading an app session: %w", err)
	}
	if row == nil || row.EndedAtMs != 0 || row.ExpiresAtMs <= s.now() {
		return nil, nil //nolint:nilnil // Nil is no session that goes on.
	}
	return &row.AppSession, nil
}

// spend uses up a code for the tokens made from it, and returns the first renewal token of an app that renews. A session
// that ended while the tokens were made gets none of them, and its code stays unspent.
func (s *Service) spend(ctx context.Context, what issuing) (string, error) {
	next := ""
	access, accessEnds := digest(what.Access), what.EndsAt
	if renews(what.App.App) {
		access, accessEnds = "", 0 // It is kept with the renewal token, and stops when that one is traded.
	}
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		next = ""
		now := s.now()
		spent, err := s.d.Requests.SpendCode(ctx, what.Request.ID, now, access, accessEnds)
		if err != nil {
			return fmt.Errorf("spending a code: %w", err)
		}
		if !spent {
			return errCodeCameTwice
		}
		if !renews(what.App.App) {
			live, err := s.liveSession(ctx, what.Session.ID, what.Session.ClientID)
			if err == nil && live == nil {
				return notValid("code")
			}
			return err
		}
		live, err := s.d.Openings.Renewed(ctx, what.Session.ID, what.Session.ClientID, now)
		if err != nil {
			return fmt.Errorf("holding the app session of a code: %w", err)
		}
		if !live {
			return notValid("code")
		}
		next = newRenewal(what.Session.ID)
		return s.keepRenewal(ctx, renewal{
			ID: what.Session.ID, Next: next, Access: renewalDigest(what.Access), AccessEndsAtMs: what.EndsAt, NowMs: now,
		})
	})
	if err != nil {
		return "", err
	}
	return next, nil
}

// codeCameTwice ends all that a code gave, after it came a second time, and returns what the app is refused with.
func (s *Service) codeCameTwice(ctx context.Context, row *store.OIDCRequest) error {
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		now := s.now()
		if err := s.d.Requests.Revoke(ctx, row.ID, now); err != nil {
			return fmt.Errorf("taking back what a code gave: %w", err)
		}
		session, err := s.d.Openings.Get(ctx, row.AppSessionID, row.ClientID)
		if err != nil {
			return fmt.Errorf("reading the app session of a code: %w", err)
		}
		if session == nil {
			return nil
		}
		ended, err := s.d.Openings.EndOne(ctx, session.ID, EndedRenewalReused, now)
		if err != nil {
			return fmt.Errorf("ending the app session of a code: %w", err)
		}
		if !ended {
			return nil
		}
		return s.noteCodeReused(ctx, row.ID, session.AppSession)
	})
	if err != nil {
		return err
	}
	return notValid("code")
}

// noteCodeReused writes that an app session ended because its code came twice, and wakes the loop that tells apps.
func (s *Service) noteCodeReused(ctx context.Context, requestID string, session identity.AppSession) error {
	details, err := json.Marshal(map[string]any{
		"app_session_id": session.ID, "why": EndedRenewalReused, "code_reused": true,
	})
	if err != nil {
		return fmt.Errorf("writing down that a code came twice: %w", err)
	}
	if err := s.d.Events.Audit(ctx, identity.AuditEvent{
		EventType: "app_closed", TenantID: session.TenantID, Actor: session.UserID, Target: session.ClientID,
		Success: true, Details: details,
	}); err != nil {
		return fmt.Errorf("writing to the audit list that a code came twice: %w", err)
	}
	store.After(ctx, func(ctx context.Context) {
		observability.LoggerFor(ctx, s.d.Log).Warn("app code reused", refusal.ProjectID(session.ProjectID),
			refusal.TenantID(session.TenantID), refusal.UserID(session.UserID),
			zap.String("client_id", session.ClientID), zap.String("request_id", requestID))
		s.wake()
	})
	return nil
}

// RenewTokens trades a renewal token for new tokens. The access token given out with it stops at once.
//
// The new tokens are for the scopes the app had. A scope that is sent may name some of them, and never another.
//
// It must not run inside a caller's transaction, as Renew must not.
func (s *Service) RenewTokens(ctx context.Context, app *Registered, token, scope string) (Issued, error) {
	provider, err := s.serving(ctx)
	if err != nil {
		return Issued{}, err
	}
	id, ours := readRenewal(token)
	if !ours || app.Client.Disabled || !renews(app.App) {
		return Issued{}, renewalRefused(refusal.AppSessionEnded)
	}
	request, err := s.d.Requests.OfAppSession(ctx, id)
	if err != nil {
		return Issued{}, fmt.Errorf("reading the request an app session came from: %w", err)
	}
	if request == nil || request.ClientID != app.Client.ID || request.RevokedAtMs != 0 {
		return Issued{}, renewalRefused(refusal.AppSessionEnded)
	}
	for _, asked := range spaced(scope) {
		if asked != passedOverScope && !slices.Contains(request.Scopes, asked) {
			return Issued{}, &ProtocolError{Code: invalidScope, Description: "a requested scope was not granted before"}
		}
	}

	what, err := s.prepare(ctx, app, provider, request)
	if err != nil {
		return Issued{}, err
	}
	if what == nil {
		return Issued{}, renewalRefused(refusal.AppSessionEnded)
	}
	// It signs first, so that a key that fails uses up no renewal token.
	issued, err := s.issue(ctx, *what)
	if err != nil {
		return Issued{}, err
	}
	_, issued.RenewalToken, err = s.renewWith(ctx, app.Client.ID, token, renewalDigest(what.Access), what.EndsAt)
	if err != nil {
		return Issued{}, err
	}
	return issued, nil
}

// issuing is what an app's tokens are made from.
type issuing struct {
	App     *Registered
	Session identity.AppSession
	Subject subject
	Request *store.OIDCRequest
	Access  string
	EndsAt  int64
	// First says that it is for a code, whose id token carries the nonce of the request.
	First bool
}

// prepare reads what the next tokens of an app session are made from, as it is now. Nil is a session that is over, or
// somebody who may not be signed in any more.
func (s *Service) prepare(ctx context.Context, app *Registered, provider Provider, request *store.OIDCRequest) (*issuing, error) {
	session, err := s.liveSession(ctx, request.AppSessionID, app.Client.ID)
	if err != nil || session == nil {
		return nil, err
	}
	who, err := s.subjectOf(ctx, app.App, *session)
	if err != nil || who == nil {
		return nil, err
	}
	return &issuing{
		App: app, Session: *session, Subject: *who, Request: request,
		Access: accessPrefix + rand.Text() + rand.Text(), EndsAt: accessEnds(app, provider, *session, s.now()),
	}, nil
}

// issue signs the id token and puts the answer together. It writes nothing. A session that is over within a second gets
// no tokens.
func (s *Service) issue(ctx context.Context, what issuing) (Issued, error) {
	now := s.now()
	seconds := (what.EndsAt - now) / 1000
	if seconds < 1 {
		return Issued{}, renewalRefused(refusal.AppSessionEnded)
	}
	issuer, err := s.Issuer(ctx)
	if err != nil {
		return Issued{}, err
	}
	idToken, err := s.d.Signer.SignClaims(ctx, idClaims(issuer, what, now))
	if err != nil {
		return Issued{}, fmt.Errorf("signing an id token: %w", err)
	}
	return Issued{
		AccessToken: what.Access, IDToken: idToken, Scope: strings.Join(what.Request.Scopes, " "), ExpiresIn: seconds,
	}, nil
}

// accessEnds returns when an access token given now is over: by the app's setting, the project's ceiling, and 300
// seconds for an app that renews, and never after its app session.
func accessEnds(app *Registered, provider Provider, session identity.AppSession, nowMs int64) int64 {
	seconds := min(app.Client.AccessTokenSeconds, provider.MaxAccessTokenSeconds)
	if renews(app.App) {
		seconds = min(seconds, renewingAccessSeconds)
	}
	return min(nowMs+seconds*1000, session.ExpiresAtMs)
}

const (
	// minVerifier and maxVerifier are how long a verifier is, by RFC 7636.
	minVerifier = 43
	maxVerifier = 128
	// ofVerifiers are the characters of one.
	ofVerifiers = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
)

// verified says whether an app that trades a code is the one that asked for it. One that asked without a challenge has
// no verifier to show, and one that shows one all the same is not that app.
func verified(challenge, verifier string) bool {
	if challenge == "" {
		return verifier == ""
	}
	if len(verifier) < minVerifier || len(verifier) > maxVerifier || strings.Trim(verifier, ofVerifiers) != "" {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	return subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(challenge)) == 1
}

// UserInfo answers an app's access token with what its scopes let it read, as it is now.
//
// It is no use of the visit: an app that reads a profile all night does not keep somebody signed in. A read that fails
// is an error, and never an answer with less in it.
func (s *Service) UserInfo(ctx context.Context, accessToken string) (map[string]any, error) {
	if _, err := s.serving(ctx); err != nil {
		return nil, err
	}
	if !drawn(accessToken, accessPrefix) {
		return nil, notValid("token")
	}
	row, err := s.requestOfAccess(ctx, accessToken)
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, notValid("token")
	}
	app, err := s.registered(ctx, row.ClientID)
	if err != nil {
		return nil, err
	}
	if app == nil || app.Client.Disabled {
		return nil, notValid("token")
	}
	session, err := s.liveSession(ctx, row.AppSessionID, row.ClientID)
	if err != nil {
		return nil, err
	}
	if session == nil {
		return nil, notValid("token")
	}
	who, err := s.subjectOf(ctx, app.App, *session)
	if err != nil {
		return nil, err
	}
	if who == nil {
		return nil, notValid("token")
	}
	return claimsFor(app, *session, *who, row.Scopes), nil
}

// requestOfAccess returns the request an access token was given for, or nil for a token that stopped or ran out. The
// digest of one stands with that request, or with the renewal token it was given out with.
func (s *Service) requestOfAccess(ctx context.Context, accessToken string) (*store.OIDCRequest, error) {
	now := s.now()
	row, err := s.d.Requests.ByAccessToken(ctx, digest(accessToken))
	if err != nil {
		return nil, fmt.Errorf("reading the request of an access token: %w", err)
	}
	if row != nil {
		if row.AccessExpiresAtMs <= now {
			return nil, nil //nolint:nilnil // Nil is a token that is over.
		}
		return row, nil
	}
	with, err := s.d.Openings.RenewalOfAccess(ctx, renewalDigest(accessToken))
	if err != nil {
		return nil, fmt.Errorf("reading what an access token was given out with: %w", err)
	}
	if with == nil || with.AccessExpiresAtMs <= now {
		return nil, nil //nolint:nilnil // Nil is a token that is over.
	}
	row, err = s.d.Requests.OfAppSession(ctx, with.AppSessionID)
	if err != nil {
		return nil, fmt.Errorf("reading the request an app session came from: %w", err)
	}
	if row == nil || row.RevokedAtMs != 0 {
		return nil, nil //nolint:nilnil // Nil is a token that is over.
	}
	return row, nil
}
