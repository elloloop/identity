// Package appweb answers apps over HTTP: the provider for apps that speak OpenID Connect, and the addresses of those
// that speak SAML. It reads requests and writes answers, and every decision is that of apps.Service.
//
// The pinned zitadel/oidc parses the protocol. It is given a request only after Bounds has held it to its shape.
package appweb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"connectrpc.com/connect"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/identity"
)

// Web answers apps over HTTP.
type Web struct {
	apps  *apps.Service
	pages Pages
	log   *zap.Logger
}

// Pages are the pages a browser is shown on the way in and out. *apppages.Pages is one.
type Pages interface {
	// AskSignOut asks somebody whether they mean to sign out. The form it holds posts to action.
	AskSignOut(w http.ResponseWriter, r *http.Request, action string, ask apps.SignOutAsk)
	// Post sends a form to an app by itself.
	Post(w http.ResponseWriter, r *http.Request, post apps.Post)
	// Declined says that the person said no to an app, and that nothing was sent to it.
	Declined(w http.ResponseWriter, r *http.Request)
	// Problem says in plain words that a request cannot be answered, without a word of what was in it.
	Problem(w http.ResponseWriter, r *http.Request, err error)
}

// New returns the handlers.
func New(service *apps.Service, pages Pages, log *zap.Logger) *Web {
	return &Web{apps: service, pages: pages, log: log}
}

// Mount puts every address of the provider and of SAML on a mux. Each path is exact, but that a company's SAML app has
// SAML's addresses with its client id after them. KeysPath is served elsewhere, as it is for every token and not only
// for those of apps.
func (s *Web) Mount(mux *http.ServeMux) {
	provider := s.provider()
	for _, path := range []string{
		apps.DiscoveryPath, apps.AuthorizePath, apps.TokenPath, apps.UserInfoPath, apps.EndSessionPath,
	} {
		mux.Handle(path, provider)
	}
	// {app} is empty at the plain address of each.
	for _, after := range []string{"", "/{app}"} {
		mux.Handle("GET "+apps.SAMLMetaPath+after, s.whileOn(true, s.samlMetadata))
		mux.Handle("GET "+apps.SAMLSSOPath+after, s.whileOn(true, s.samlSignIn))
		mux.Handle("POST "+apps.SAMLSSOPath+after, s.whileOn(true, s.samlSignIn))
		mux.Handle("GET "+apps.SAMLSLOPath+after, s.whileOn(true, s.samlSignOut))
		mux.Handle("POST "+apps.SAMLSLOPath+after, s.whileOn(true, s.samlSignOut))
	}
	mux.Handle("GET "+apps.SAMLAnswerPath, s.whileOn(true, s.samlAnswer))
}

// whileOn serves an address only while the project lets its people open other apps, and by SAML where saml is set. While
// it does not, the address is one that is not there.
func (s *Web) whileOn(saml bool, next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		oidcOn, samlOn, err := s.apps.Serves(r.Context())
		switch {
		case err != nil:
			s.writeError(w, r, err)
		case !oidcOn, saml && !samlOn:
			http.NotFound(w, r)
		default:
			next(w, r)
		}
	})
}

// provider returns the handler of the OpenID Connect addresses. The engine serves discovery only at the root and has no
// page for signing out, so those two are answered beside it. It writes no challenge with a 401 either, which must carry
// one.
//
// A new grant is a method on protocol in a file of its own and a word in grants. Nothing here changes for it.
func (s *Web) provider() http.Handler {
	engine := op.RegisterServer(protocol{apps: s.apps, log: s.log}, op.Endpoints{
		Authorization: op.NewEndpoint(apps.AuthorizePath),
		Token:         op.NewEndpoint(apps.TokenPath),
		Userinfo:      op.NewEndpoint(apps.UserInfoPath),
	}, op.WithServerCORSOptions(nil))
	return s.whileOn(false, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case apps.DiscoveryPath:
			s.discover(w, r)
		case apps.EndSessionPath:
			s.signOut(w, r)
		case apps.AuthorizePath:
			s.ask(engine, w, r)
		case apps.TokenPath:
			answer := challenge{ResponseWriter: w, says: `Basic realm="oidc"`}
			if refusedHere(answer, r) {
				noted(r.Context(), s.log, r.URL.Path, errUnserved)
				return
			}
			engine.ServeHTTP(answer, r)
		case apps.UserInfoPath:
			says := "Bearer"
			if r.Header.Get("Authorization") != "" {
				says = `Bearer error="` + invalidToken + `"`
			}
			engine.ServeHTTP(challenge{ResponseWriter: w, says: says}, r)
		default:
			http.NotFound(w, r)
		}
	})
}

// discover answers with what the provider says of itself.
func (s *Web) discover(w http.ResponseWriter, r *http.Request) {
	says, err := s.apps.Discovery(r.Context())
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	body, err := json.Marshal(says)
	if err != nil {
		s.writeError(w, r, fmt.Errorf("writing what the provider says of itself: %w", err))
		return
	}
	writeDocument(w, "application/json", body)
}

// writeDocument writes a document that says the same to everybody. Whoever reads it may keep it for five minutes, as
// nothing else here may be kept.
func writeDocument(w http.ResponseWriter, mediaType string, body []byte) {
	h := w.Header()
	h.Del("Pragma")
	h.Set("Cache-Control", "public, max-age=300")
	h.Set("Content-Type", mediaType)
	_, _ = w.Write(body)
}

// protocol is the provider as the engine calls it. The engine's own checks come after ours and find nothing to refuse.
type protocol struct {
	op.UnimplementedServer
	apps *apps.Service
	log  *zap.Logger
}

// refuse returns an error as the protocol says it. The log has why, of a refusal at path as of a fault.
func (p protocol) refuse(ctx context.Context, path string, err error) error {
	noted(ctx, p.log, path, err)
	said := oidcError(err)
	if errors.Is(said, oidc.ErrServerError()) {
		p.log.Error("an app could not be answered", zap.Error(err))
	}
	return said
}

// VerifyAuthRequest makes the whole decision on an app's request, and hands the engine one that its own checks pass:
// a refusal of the engine's would leave out iss. Why a request goes nowhere is kept in asked, for the page that says it.
func (p protocol) VerifyAuthRequest(ctx context.Context, r *op.Request[oidc.AuthRequest]) (*op.ClientRequest[oidc.AuthRequest], error) {
	a, ok := askedIn(ctx)
	if !ok {
		return nil, p.refuse(ctx, apps.AuthorizePath, errors.New("an app's request came without what the app sent"))
	}
	clientID, redirectURI := a.sent.Get("client_id"), a.sent.Get("redirect_uri")
	app, err := p.apps.ClientFor(ctx, clientID, redirectURI)
	if err != nil {
		a.err = err
		return nil, oidcError(err)
	}
	next, err := p.apps.Start(ctx, app, apps.AuthorizeRequest{
		ResponseType:        a.sent.Get("response_type"),
		ResponseMode:        a.sent.Get("response_mode"),
		Scope:               a.sent.Get("scope"),
		State:               a.sent.Get("state"),
		Nonce:               a.sent.Get("nonce"),
		CodeChallenge:       a.sent.Get("code_challenge"),
		CodeChallengeMethod: a.sent.Get("code_challenge_method"),
		Prompt:              a.sent.Get("prompt"),
		MaxAge:              a.sent.Get("max_age"),
		RequestObject:       a.sent.Has("request") || a.sent.Has("request_uri"),
		Framed:              a.framed,
		Network:             identity.CallerOf(ctx).Network,
	}, redirectURI)
	if err != nil {
		a.err = err
		return nil, oidcError(err)
	}
	taken := *r
	taken.Data = &oidc.AuthRequest{
		ClientID:     clientID,
		RedirectURI:  redirectURI,
		ResponseType: oidc.ResponseTypeCode,
		Scopes:       oidc.SpaceDelimitedArray{oidc.ScopeOpenID},
	}
	return &op.ClientRequest[oidc.AuthRequest]{Request: &taken, Client: party{app: app, next: next}}, nil
}

// Authorize sends the browser where VerifyAuthRequest decided. Its error has a status, as the engine would send one
// without a status to the app.
func (p protocol) Authorize(_ context.Context, r *op.ClientRequest[oidc.AuthRequest]) (*op.Redirect, error) {
	asking, ok := r.Client.(party)
	if !ok || asking.next == "" {
		return nil, op.NewStatusError(oidc.ErrServerError(), http.StatusInternalServerError)
	}
	return op.NewRedirect(asking.next), nil
}

// VerifyClient knows the app that calls the token endpoint. It is known by its secret and by nothing else, so an
// assertion is refused and not passed over.
func (p protocol) VerifyClient(ctx context.Context, r *op.Request[op.ClientCredentials]) (op.Client, error) {
	if r.Data.ClientAssertion != "" || r.Data.ClientAssertionType != "" {
		return nil, op.NewStatusError(oidc.ErrInvalidClient(), http.StatusUnauthorized)
	}
	app, err := p.apps.Calling(ctx, r.Data.ClientID, r.Data.ClientSecret)
	if unauthenticated(err) {
		noted(ctx, p.log, apps.TokenPath, err)
		return nil, op.NewStatusError(oidc.ErrInvalidClient(), http.StatusUnauthorized)
	}
	if err != nil {
		return nil, p.refuse(ctx, apps.TokenPath, err)
	}
	return party{app: app}, nil
}

// unauthenticated says whether an error is the refusal of somebody who did not show who they are.
func unauthenticated(err error) bool {
	var refused *identity.Refusal
	return errors.As(err, &refused) && refused.Code == connect.CodeUnauthenticated
}

// CodeExchange trades a code for tokens.
func (p protocol) CodeExchange(ctx context.Context, r *op.ClientRequest[oidc.AccessTokenRequest]) (*op.Response, error) {
	calling, ok := r.Client.(party)
	if !ok {
		return nil, p.refuse(ctx, apps.TokenPath, errNoParty)
	}
	issued, err := p.apps.Redeem(ctx, calling.app, r.Data.Code, r.Data.RedirectURI, r.Data.CodeVerifier)
	if err != nil {
		return nil, p.refuse(ctx, apps.TokenPath, err)
	}
	return tokensOut(issued), nil
}

// errNoParty is a fault of ours: every client the engine has is one that VerifyClient returned.
var errNoParty = errors.New("the engine named a client that is not an app")

// RefreshToken trades a renewal token for new tokens. The scope is given as it was sent, since none and an empty one
// both ask for what the app has.
func (p protocol) RefreshToken(ctx context.Context, r *op.ClientRequest[oidc.RefreshTokenRequest]) (*op.Response, error) {
	calling, ok := r.Client.(party)
	if !ok {
		return nil, p.refuse(ctx, apps.TokenPath, errNoParty)
	}
	issued, err := p.apps.RenewTokens(ctx, calling.app, r.Data.RefreshToken, r.Form.Get("scope"))
	if err != nil {
		return nil, p.refuse(ctx, apps.TokenPath, err)
	}
	return tokensOut(issued), nil
}

// UserInfo answers an access token with what the app may read.
func (p protocol) UserInfo(ctx context.Context, r *op.Request[oidc.UserInfoRequest]) (*op.Response, error) {
	claims, err := p.apps.UserInfo(ctx, r.Data.AccessToken)
	if unauthenticated(err) {
		noted(ctx, p.log, apps.UserInfoPath, err)
		return nil, op.NewStatusError(&oidc.Error{ErrorType: invalidToken}, http.StatusUnauthorized)
	}
	if err != nil {
		return nil, p.refuse(ctx, apps.UserInfoPath, err)
	}
	return op.NewResponse(claims), nil
}

// tokensOut writes tokens as the protocol names them.
func tokensOut(issued apps.Issued) *op.Response {
	return op.NewResponse(oidc.AccessTokenResponse{
		AccessToken:  issued.AccessToken,
		TokenType:    oidc.BearerToken,
		RefreshToken: issued.RenewalToken,
		ExpiresIn:    uint64(issued.ExpiresIn), //nolint:gosec // G115: a token lasts from a minute up, never less than nothing.
		IDToken:      issued.IDToken,
		Scope:        strings.Fields(issued.Scope),
	})
}
