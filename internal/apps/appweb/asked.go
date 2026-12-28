package appweb

import (
	"context"
	"errors"
	"net/http"
	"net/url"
)

// asked is the answer to a browser that an app sent here. A refusal of the engine's is written for a program, and the
// one who reads this answer is a person: it is held back, and a page says it.
type asked struct {
	http.ResponseWriter
	// sent is all that the app sent. The engine is given only what its own checks need.
	sent url.Values
	// framed says that a page shows the request in a frame.
	framed bool
	// err is why the request is not taken, and nil where the engine alone refused it.
	err     error
	refused bool
}

type askedKey struct{}

// errRefusedByEngine is a fault of ours: the engine is given nothing it could refuse.
var errRefusedByEngine = errors.New("the engine refused a request that was taken")

// WriteHeader holds a refusal back.
func (a *asked) WriteHeader(status int) {
	if status >= http.StatusBadRequest {
		a.refused = true
		return
	}
	a.ResponseWriter.WriteHeader(status)
}

// Write drops the words of a refusal that was held back.
func (a *asked) Write(body []byte) (int, error) {
	if a.refused {
		return len(body), nil
	}
	return a.ResponseWriter.Write(body)
}

// askedIn returns the request that a call of the engine is about.
func askedIn(ctx context.Context) (*asked, bool) {
	a, ok := ctx.Value(askedKey{}).(*asked)
	return a, ok
}

// ask answers a browser at AuthorizePath: by way of the engine to where the request goes next, or with a page that says
// why it goes nowhere.
func (s *Web) ask(engine http.Handler, w http.ResponseWriter, r *http.Request) {
	a := &asked{ResponseWriter: w, sent: r.Form, framed: inFrame(r)}
	given := r.WithContext(context.WithValue(r.Context(), askedKey{}, a))
	given.Form = url.Values{"client_id": {r.Form.Get("client_id")}, "redirect_uri": {r.Form.Get("redirect_uri")}}
	engine.ServeHTTP(a, given)
	if !a.refused {
		return
	}
	if a.err == nil {
		a.err = errRefusedByEngine
	}
	s.writeError(w, r, a.err)
}

// inFrame says whether a browser asks for something that a page shows in a frame. Every browser this service works in says
// so itself, and no page can say it for one.
func inFrame(r *http.Request) bool {
	into := r.Header.Get("Sec-Fetch-Dest")
	return into == "iframe" || into == "frame"
}
