package appweb

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// signOutCookie holds the secret that ties a page that asks "sign out?" to the browser it is shown in. Its prefix makes
// a browser take it only from this very host, over https, so no neighbour can plant one.
const signOutCookie = "__Host-app-sign-out"

// signOutCookieLasts is as long as the page's ticket is good.
const signOutCookieLasts = 5 * time.Minute

// signOut answers an app that signs somebody out, and the page that asked them first.
func (s *Web) signOut(w http.ResponseWriter, r *http.Request) {
	if r.PostForm.Has("confirm_ticket") {
		s.confirmSignOut(w, r)
		return
	}
	answer, err := s.apps.SignOut(r.Context(), apps.SignOut{
		IDTokenHint: r.Form.Get("id_token_hint"),
		ClientID:    r.Form.Get("client_id"),
		ReturnTo:    r.Form.Get("post_logout_redirect_uri"),
		State:       r.Form.Get("state"),
	})
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	if answer.Ask == nil {
		http.Redirect(w, r, answer.Redirect, http.StatusFound)
		return
	}
	remember(w, signOutCookie, answer.Ask.Browser, signOutCookieLasts, http.SameSiteStrictMode)
	s.pages.AskSignOut(w, r, apps.EndSessionPath, *answer.Ask)
}

// confirmSignOut takes the form of that page. Another site can post the same form, so it counts only from this
// service's own origin and with the secret of the browser the page was shown in.
func (s *Web) confirmSignOut(w http.ResponseWriter, r *http.Request) {
	issuer, err := s.apps.Issuer(r.Context())
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	if !fromHere(r, issuer) {
		s.writeError(w, r, identity.Refuse(connect.CodePermissionDenied, refusal.AppRequestUnknown,
			"nobody was signed out: this came from another site"))
		return
	}
	next, err := s.apps.ConfirmSignOut(r.Context(), apps.SignOutConfirmed{
		Ticket:   r.PostForm.Get("confirm_ticket"),
		Browser:  remembered(r, signOutCookie),
		ClientID: r.PostForm.Get("client_id"),
		ReturnTo: r.PostForm.Get("post_logout_redirect_uri"),
		State:    r.PostForm.Get("state"),
	})
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	forget(w, signOutCookie, http.SameSiteStrictMode)
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// fromHere says whether a browser posted a form from this service's own origin. A browser that names no origin may
// name the page instead. One that names neither is not believed.
func fromHere(r *http.Request, issuer string) bool {
	named := r.Header.Get("Origin")
	if named == "" {
		named = r.Header.Get("Referer")
	}
	from, err := url.Parse(named)
	if err != nil || from.Host == "" {
		return false
	}
	here, err := url.Parse(issuer)
	if err != nil {
		return false
	}
	return from.Scheme == here.Scheme && strings.EqualFold(from.Host, here.Host)
}

// writeError answers a browser whose request got nowhere. The page tells a person what they can do about a refusal,
// and says only "something went wrong" of a fault. The log has why, of both.
func (s *Web) writeError(w http.ResponseWriter, r *http.Request, err error) {
	noted(r.Context(), s.log, r.URL.Path, err)
	s.pages.Problem(w, r, err)
}
