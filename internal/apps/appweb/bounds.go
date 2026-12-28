package appweb

import (
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"slices"
	"strings"

	"connectrpc.com/connect"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// maxRequestBytes is how long a query or a body may be.
const maxRequestBytes = 64 << 10

// maxSAMLRequestBytes is the same for SAML, whose messages are larger.
const maxSAMLRequestBytes = 128 << 10

// formType is the one media type a body may have.
const formType = "application/x-www-form-urlencoded"

// grants are the grants the token endpoint serves.
var grants = []oidc.GrantType{oidc.GrantTypeCode, oidc.GrantTypeRefreshToken}

// shape is what a request to an address must look like.
type shape struct {
	get, post bool
	most      int64
	// noQuery refuses a POST that has a query too.
	noQuery bool
}

// takes says whether a request may come by a method.
func (s shape) takes(method string) bool {
	return s.get && method == http.MethodGet || s.post && method == http.MethodPost
}

// allow names the methods for the header that a 405 carries.
func (s shape) allow() string {
	switch {
	case !s.post:
		return http.MethodGet
	case !s.get:
		return http.MethodPost
	default:
		return http.MethodGet + ", " + http.MethodPost
	}
}

// shapes are the addresses of this package, and what each takes.
var shapes = map[string]shape{
	apps.DiscoveryPath:  {get: true, most: maxRequestBytes},
	apps.AuthorizePath:  {get: true, post: true, most: maxRequestBytes},
	apps.TokenPath:      {post: true, most: maxRequestBytes, noQuery: true},
	apps.UserInfoPath:   {get: true, post: true, most: maxRequestBytes},
	apps.EndSessionPath: {get: true, post: true, most: maxRequestBytes},
	apps.SAMLMetaPath:   {get: true, most: maxRequestBytes},
	apps.SAMLSSOPath:    {get: true, post: true, most: maxSAMLRequestBytes},
	apps.SAMLSLOPath:    {get: true, post: true, most: maxSAMLRequestBytes},
	apps.SAMLAnswerPath: {get: true, most: maxRequestBytes},
}

// appPaths are the addresses that a company's SAML app has of its own too, each with its client id after it.
var appPaths = []string{apps.SAMLMetaPath, apps.SAMLSSOPath, apps.SAMLSLOPath}

// shapeOf returns what the address of a path takes, and says whether it is one of this package. Whatever stands below
// an app's address is held to that address's shape: the mux reads an escaped slash as a part of the client id, and the
// path here shows it as a slash.
func shapeOf(path string) (shape, bool) {
	for _, above := range appPaths {
		if strings.HasPrefix(path, above+"/") {
			return shapes[above], true
		}
	}
	want, ours := shapes[path]
	return want, ours
}

// Bounds holds a request to these addresses to its shape before anything parses it, and gives every answer the headers
// that keep it out of caches and frames. Any other address passes untouched.
func Bounds(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		want, ours := shapeOf(r.URL.Path)
		if !ours {
			next.ServeHTTP(w, r)
			return
		}
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("Pragma", "no-cache")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		if status, ok := wellFormed(r, want); !ok {
			if status == http.StatusMethodNotAllowed {
				h.Set("Allow", want.allow())
			}
			http.Error(w, "invalid request", status)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, want.most)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		// Two readers of a parameter that comes twice may each take a different one.
		for _, values := range r.Form {
			if len(values) != 1 {
				http.Error(w, "invalid request", http.StatusBadRequest)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// wellFormed says whether a request has the method, the media type and the parameters in the places its address takes.
func wellFormed(r *http.Request, want shape) (status int, ok bool) {
	if int64(len(r.URL.RawQuery)) > want.most || len(r.Header.Values("Authorization")) > 1 {
		return http.StatusBadRequest, false
	}
	if !want.takes(r.Method) {
		return http.StatusMethodNotAllowed, false
	}
	if r.Method == http.MethodPost {
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if r.ContentLength != 0 && (err != nil || media != formType) {
			return http.StatusUnsupportedMediaType, false
		}
		if want.noQuery && r.URL.RawQuery != "" {
			return http.StatusBadRequest, false
		}
	}
	// Addresses are written into logs, so no access token is taken from one.
	if r.URL.Path == apps.UserInfoPath && r.URL.Query().Has("access_token") {
		return http.StatusBadRequest, false
	}
	return 0, true
}

// refusedHere answers a token request that the provider does not serve. The engine's own answers repeat what was sent,
// and none of ours does.
func refusedHere(w http.ResponseWriter, r *http.Request) bool {
	switch grant := r.Form.Get("grant_type"); {
	case grant == "":
		writeProtocolError(w, http.StatusBadRequest, oidc.ErrInvalidRequest().WithDescription("grant_type is missing"))
	case !slices.Contains(grants, oidc.GrantType(grant)):
		writeProtocolError(w, http.StatusBadRequest, oidc.ErrUnsupportedGrantType().WithDescription("this grant_type is not served"))
	case r.Form.Has("client_assertion") || r.Form.Has("client_assertion_type"):
		writeProtocolError(w, http.StatusUnauthorized, oidc.ErrInvalidClient().WithDescription("an app is known by its secret only"))
	default:
		return false
	}
	return true
}

// writeProtocolError writes a refusal as the token endpoint gives one.
func writeProtocolError(w http.ResponseWriter, status int, refused *oidc.Error) {
	body, err := json.Marshal(refused)
	if err != nil {
		http.Error(w, string(oidc.ServerError), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// The codes of the protocol that the engine has no name for.
const (
	temporarilyUnavailable = "temporarily_unavailable"
	invalidToken           = "invalid_token"
)

// oidcError returns a refusal of apps.Service as the protocol says it. Any other error is a server_error, and says
// nothing of its cause.
func oidcError(err error) error {
	var protocol *apps.ProtocolError
	if errors.As(err, &protocol) {
		return &oidc.Error{ErrorType: inTypeOf(oidc.InvalidRequest, protocol.Code), Description: protocol.Description}
	}
	var refused *identity.Refusal
	if !errors.As(err, &refused) {
		return oidc.ErrServerError()
	}
	if refused.Reason == refusal.AppProviderOff || refused.Code == connect.CodeNotFound {
		return op.NewStatusError(&oidc.Error{ErrorType: oidc.InvalidRequest, Description: "not found"}, http.StatusNotFound)
	}
	switch refused.Code {
	case connect.CodeUnauthenticated, connect.CodePermissionDenied:
		return &oidc.Error{ErrorType: oidc.InvalidGrant, Description: refused.Say}
	case connect.CodeInvalidArgument:
		return &oidc.Error{ErrorType: oidc.InvalidRequest, Description: refused.Say}
	case connect.CodeResourceExhausted:
		return op.NewStatusError(&oidc.Error{ErrorType: temporarilyUnavailable, Description: refused.Say}, http.StatusTooManyRequests)
	case connect.CodeUnavailable:
		return op.NewStatusError(&oidc.Error{ErrorType: temporarilyUnavailable, Description: refused.Say}, http.StatusServiceUnavailable)
	default:
		return oidc.ErrServerError()
	}
}

// inTypeOf gives a word the type of another. The engine keeps the type of its error codes to itself.
func inTypeOf[T ~string](_ T, word string) T { return T(word) }

// challenge adds the header a 401 must carry.
type challenge struct {
	http.ResponseWriter
	says string
}

// WriteHeader adds WWW-Authenticate to a 401.
func (c challenge) WriteHeader(status int) {
	if status == http.StatusUnauthorized {
		c.Header().Set("WWW-Authenticate", c.says)
	}
	c.ResponseWriter.WriteHeader(status)
}
