package appweb

import (
	"net/http"
	"time"

	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/apps/samlapp"
	"github.com/elloloop/identity/internal/identity"
)

// samlCookie holds the secret that ties the answer of a SAML request to the browser that brought the request. It is Lax:
// the browser comes back for the answer by following an address, whichever page sent it there.
const samlCookie = "__Host-app-saml"

// samlCookieLasts is as long as a request waits for somebody to sign in and decide.
const samlCookieLasts = 10 * time.Minute

// samlMetadata answers with the document a SAML app reads: that of the company's app the address names, or the
// project's own.
func (s *Web) samlMetadata(w http.ResponseWriter, r *http.Request) {
	document, err := s.apps.SAMLMetadata(r.Context(), r.PathValue("app"))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeDocument(w, "application/samlmetadata+xml", document)
}

// samlSignIn takes the request of a SAML app. A refusal goes to the person, never to an address the request named.
func (s *Web) samlSignIn(w http.ResponseWriter, r *http.Request) {
	next, refused, browser, err := s.apps.SAMLStart(r.Context(), sentBy(r), identity.CallerOf(r.Context()).Network)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	if refused != nil {
		s.pages.Post(w, r, *refused)
		return
	}
	remember(w, samlCookie, browser, samlCookieLasts, http.SameSiteLaxMode)
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// samlAnswer hands a decided request's answer to the app, by the browser. Of a no the person is told that it holds, and
// the app nothing.
func (s *Web) samlAnswer(w http.ResponseWriter, r *http.Request) {
	if r.Form.Has(apps.SAMLDeclined) {
		s.pages.Declined(w, r)
		return
	}
	post, err := s.apps.SAMLAnswer(r.Context(), r.Form.Get("code"), remembered(r, samlCookie))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	forget(w, samlCookie, http.SameSiteLaxMode)
	s.pages.Post(w, r, post)
}

// samlSignOut takes a SAML app's word that somebody signs out. What an app answers to a word of ours changes nothing
// here, so nobody reads it.
func (s *Web) samlSignOut(w http.ResponseWriter, r *http.Request) {
	if r.Form.Has("SAMLResponse") {
		w.WriteHeader(http.StatusOK)
		return
	}
	post, err := s.apps.SAMLSignOut(r.Context(), sentBy(r))
	switch {
	case err != nil:
		s.writeError(w, r, err)
	case post == nil:
		http.Redirect(w, r, apps.SignedOutPath, http.StatusSeeOther)
	default:
		s.pages.Post(w, r, *post)
	}
}

// sentBy reads a SAML message out of a request. In an address the signature stands beside the message and covers the
// very characters of the query. In a form it is inside the message, so one beside it is passed over.
func sentBy(r *http.Request) samlapp.Sent {
	if r.Method == http.MethodPost {
		return samlapp.Sent{
			App: r.PathValue("app"), Message: r.PostForm.Get("SAMLRequest"), RelayState: r.PostForm.Get("RelayState"),
		}
	}
	return samlapp.Sent{
		App:        r.PathValue("app"),
		Message:    r.Form.Get("SAMLRequest"),
		RelayState: r.Form.Get("RelayState"),
		Query:      r.URL.RawQuery,
		SigAlg:     r.Form.Get("SigAlg"),
		Signature:  r.Form.Get("Signature"),
	}
}
