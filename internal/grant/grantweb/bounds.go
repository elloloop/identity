package grantweb

import (
	"errors"
	"mime"
	"net/http"
	"slices"
	"strings"

	"github.com/elloloop/identity/internal/grant"
)

// How long a query or a body may be. No program that behaves comes near either.
const (
	maxFormBytes         = 64 << 10
	maxRegistrationBytes = 16 << 10
)

// The media types a body may have.
const (
	formType = "application/x-www-form-urlencoded"
	jsonType = "application/json"
)

// shape is what a request to an address must look like.
type shape struct {
	get, post bool
	media     string
	most      int64
	// anyOrigin says that a program in a web page of any origin may call it, so a browser's question before the call is
	// answered.
	anyOrigin bool
	// many are the names that may come more than once.
	many []string
}

// takes says whether a request may come by a method.
func (s shape) takes(method string) bool {
	return s.get && method == http.MethodGet || s.post && method == http.MethodPost
}

// allow names the methods, for the header of a 405 and for a browser that asks.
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

// shapes are the addresses of this package, and what each takes. The document's address is the beginning of others.
var shapes = map[string]shape{
	grant.MetadataPath:   {get: true, most: maxFormBytes, anyOrigin: true},
	grant.AuthorizePath:  {get: true, post: true, media: formType, most: maxFormBytes, many: []string{"resource"}},
	grant.TokenPath:      {post: true, media: formType, most: maxFormBytes, anyOrigin: true, many: []string{"resource"}},
	grant.RevokePath:     {post: true, media: formType, most: maxFormBytes, anyOrigin: true},
	grant.RegisterPath:   {post: true, media: jsonType, most: maxRegistrationBytes, anyOrigin: true},
	grant.DevicePath:     {post: true, media: formType, most: maxFormBytes, many: []string{"resource"}},
	grant.IntrospectPath: {post: true, media: formType, most: maxFormBytes},
}

// asksHeaders are the headers that a program in a web page sends, and asksAgainSeconds is for how long its browser need
// not ask whether it may.
const (
	asksHeaders      = "Content-Type, Authorization, MCP-Protocol-Version"
	asksAgainSeconds = "86400"
)

// Bounds holds a request to these addresses to its shape before anything reads it, and gives every answer the headers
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
		if want.anyOrigin {
			readByAnyOrigin(h) // A refusal on the way in is read by the page that asked too.
		}
		if want.anyOrigin && r.Method == http.MethodOptions {
			h.Set("Access-Control-Allow-Methods", want.allow())
			h.Set("Access-Control-Allow-Headers", asksHeaders)
			h.Set("Access-Control-Max-Age", asksAgainSeconds)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if status, ok := wellFormed(r, want); !ok {
			if status == http.StatusMethodNotAllowed {
				h.Set("Allow", want.allow())
			}
			misshapen(w, want, status)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, want.most)
		if status, ok := readForm(r, want); !ok {
			misshapen(w, want, status)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// shapeOf returns the shape of an address, and false for one that is not of this package.
func shapeOf(path string) (shape, bool) {
	if strings.HasPrefix(path, grant.MetadataPath+"/") {
		path = grant.MetadataPath
	}
	want, ours := shapes[path]
	return want, ours
}

// wellFormed says whether a request has the method, the media type and the places that its address takes, and which
// status says so where not.
//
// Addresses are written into logs on the way here, so a call that carries a secret may have nothing in its query.
func wellFormed(r *http.Request, want shape) (status int, ok bool) {
	if !want.takes(r.Method) {
		return http.StatusMethodNotAllowed, false
	}
	if int64(len(r.URL.RawQuery)) > want.most || len(r.Header.Values("Authorization")) > 1 {
		return http.StatusBadRequest, false
	}
	if r.Method != http.MethodPost {
		return 0, true
	}
	if r.URL.RawQuery != "" && r.URL.Path != grant.AuthorizePath {
		return http.StatusBadRequest, false
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.ContentLength != 0 && (err != nil || media != want.media) {
		return http.StatusUnsupportedMediaType, false
	}
	return 0, true
}

// readForm reads what was sent as a form, and leaves any other body to the one it is for. It returns the status for a
// form that cannot be read, or has a name twice that may be there once: two readers of it may each take another one.
func readForm(r *http.Request, want shape) (status int, ok bool) {
	if err := r.ParseForm(); err != nil {
		if _, long := errors.AsType[*http.MaxBytesError](err); long {
			return http.StatusRequestEntityTooLarge, false
		}
		return http.StatusBadRequest, false
	}
	for name, values := range r.Form {
		if len(values) > 1 && !slices.Contains(want.many, name) {
			return http.StatusBadRequest, false
		}
	}
	return 0, true
}

// misshapen answers a request that has not the shape of its address. A program reads the standard's word for that (RFC
// 6749, 5.2). What is opened in a browser says it in a sentence.
func misshapen(w http.ResponseWriter, want shape, status int) {
	if want.get {
		http.Error(w, "This address was opened in a way that it does not take.", status)
		return
	}
	w.Header().Set("Content-Type", jsonType)
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`{"error":"invalid_request"}`)) // An error here is a caller who has gone.
}

// forAnyOrigin lets a program in a web page of any origin read the answer. The page of an origin that the project named
// may send cookies elsewhere; here none is read, so that is taken back.
func forAnyOrigin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		readByAnyOrigin(w.Header())
		next(w, r)
	}
}

// readByAnyOrigin writes the headers that let a web page of any origin read an answer.
func readByAnyOrigin(h http.Header) {
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Access-Control-Expose-Headers", "WWW-Authenticate, Retry-After")
	h.Del("Access-Control-Allow-Credentials")
}
