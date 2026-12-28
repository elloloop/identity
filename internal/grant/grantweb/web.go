// Package grantweb is what programs speak with this service: the addresses of OAuth 2.1, under /oauth, and the document
// that names them. It reads a request, asks the grant package, and writes the answer in the standards' words. It decides
// nothing.
//
// Programs that stand in a web page call some of these addresses from an origin that nobody named before, so those
// answer any origin. None of them reads a cookie, so an origin gains nothing by it. The address where a person's browser
// begins is not among them.
package grantweb

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/grant"
	"github.com/elloloop/identity/internal/identity"
)

// Programs is what answers. *grant.Service is one.
type Programs interface {
	Metadata(ctx context.Context) (map[string]any, error)
	Authorize(ctx context.Context, ask grant.Ask) (string, error)
	AskByCode(ctx context.Context, ask grant.Ask, c grant.Credentials) (grant.Codes, error)
	Poll(ctx context.Context, c grant.Credentials, code string) (grant.Tokens, error)
	Trade(ctx context.Context, c grant.Credentials, code, redirect, verifier string, resources []string) (grant.Tokens, error)
	Renew(ctx context.Context, c grant.Credentials, refresh, scope string, resources []string) (grant.Tokens, error)
	Revoke(ctx context.Context, c grant.Credentials, token string) error
	Register(ctx context.Context, body []byte, network string) (grant.Registered, error)
	Introspect(ctx context.Context, serviceID, secret, token, clientAddress string) (grant.Worth, error)
}

var _ Programs = (*grant.Service)(nil)

// Pages shows a person what is wrong with a request that cannot be sent back to a program.
type Pages interface {
	Problem(w http.ResponseWriter, r *http.Request, err error)
}

// Web is the handlers of these addresses.
type Web struct {
	programs Programs
	pages    Pages
	log      *zap.Logger
}

// New returns the handlers.
func New(programs Programs, pages Pages, log *zap.Logger) *Web {
	return &Web{programs: programs, pages: pages, log: log}
}

// Mount puts every address on a mux. Bounds has let nothing past that has another shape than the address takes. The
// document is served with a path after its name too, as a program that was told of an issuer with a path looks there.
func (s *Web) Mount(mux *http.ServeMux) {
	mux.HandleFunc(grant.MetadataPath, forAnyOrigin(s.metadata))
	mux.HandleFunc(grant.MetadataPath+"/", forAnyOrigin(s.metadata))
	mux.HandleFunc(grant.AuthorizePath, s.authorize)
	mux.HandleFunc(grant.TokenPath, forAnyOrigin(s.token))
	mux.HandleFunc(grant.RevokePath, forAnyOrigin(s.revoke))
	mux.HandleFunc(grant.RegisterPath, forAnyOrigin(s.register))
	mux.HandleFunc(grant.DevicePath, s.askByCode)
	mux.HandleFunc(grant.IntrospectPath, s.introspect)
}

// metadata answers with what this service says of itself (RFC 8414), at the root and at the issuer's own path.
func (s *Web) metadata(w http.ResponseWriter, r *http.Request) {
	says, err := s.programs.Metadata(r.Context())
	if err != nil {
		s.writeFault(w, r, err)
		return
	}
	if says == nil {
		http.NotFound(w, r)
		return
	}
	path, err := issuersPath(says)
	if err != nil {
		s.writeFault(w, r, err)
		return
	}
	if after := strings.TrimPrefix(r.URL.Path, grant.MetadataPath); after != "" && after != path {
		http.NotFound(w, r) // Another project's document is never read as this one's.
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=300") // It says the same to all.
	w.Header().Del("Pragma")
	s.writeJSON(w, http.StatusOK, says)
}

// issuersPath returns the path of the issuer that a document names, without a slash at its end. It is empty for an
// issuer that has none.
func issuersPath(says map[string]any) (string, error) {
	issuer, ok := says["issuer"].(string)
	if !ok {
		return "", errors.New("the document of this service names no issuer")
	}
	at, err := url.Parse(issuer)
	if err != nil {
		return "", fmt.Errorf("reading the issuer of this service: %w", err)
	}
	return strings.TrimSuffix(at.Path, "/"), nil
}

// authorize takes a person's browser that a program sent here, and sends it on: to the page that asks, or back.
//
// What is asked is read by name, and anything else that was sent is left unread. A program that sends the address of the
// person along (login_hint) has it neither used nor written down.
func (s *Web) authorize(w http.ResponseWriter, r *http.Request) {
	to, err := s.programs.Authorize(r.Context(), grant.Ask{
		ResponseType: r.Form.Get("response_type"),
		ClientID:     r.Form.Get("client_id"),
		RedirectURI:  r.Form.Get("redirect_uri"),
		Scope:        r.Form.Get("scope"),
		State:        r.Form.Get("state"),
		Challenge:    r.Form.Get("code_challenge"),
		Method:       r.Form.Get("code_challenge_method"),
		Resources:    r.Form["resource"],
		Network:      identity.CallerOf(r.Context()).Network,
	})
	if err != nil {
		if refused, ok := errors.AsType[*identity.Refusal](err); ok {
			s.noteRefused(r, refused) // Pages writes down a fault, and no refusal.
		}
		s.pages.Problem(w, r, err)
		return
	}
	w.Header().Set("Location", to)
	w.WriteHeader(http.StatusSeeOther) // Which a browser follows with a GET, after a POST too.
}
