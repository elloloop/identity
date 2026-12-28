package connection

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
)

const (
	// maxReturnBytes is the longest form a company's page may post: a SAML answer in base64, and the state.
	maxReturnBytes = 800 << 10
	// maxStateBytes is the longest state that is looked up. Those this service makes are far shorter.
	maxStateBytes = 200
)

// What became of an answer, for the log.
const (
	returnHandedOn     = "handed_on"
	returnDeclined     = "declined"
	returnUnreadable   = "unreadable"
	returnUnasked      = "unasked"
	returnOtherCompany = "other_company"
	returnOtherIssuer  = "other_issuer"
	returnFault        = "fault"
)

// handOverScript follows the one link of the page at once. Its text is fixed, so the page's policy lets it run by its
// digest and nothing beside it.
const handOverScript = `location.replace(document.getElementById("on").href)`

// The two pages of this file. Neither names a cause, or repeats anything the browser brought but the address the
// hand-over leads to.
var (
	handOverTemplate = template.Must(template.New("hand_over").Parse(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Signing in</title></head>
<body>
<p><a id="on" href="{{.}}">Go on to the app</a></p>
<script>` + handOverScript + `</script>
</body>
</html>
`))
	sorryTemplate = template.Must(template.New("sorry").Parse(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{with .Name}}{{.}}: {{end}}Sign in again</title>
<style>
body { margin: 0; padding: 4rem 1.5rem; font: 1rem/1.5 system-ui, sans-serif; text-align: center }
h1 { font-size: 1.25rem{{with .Color}}; color: {{.}}{{end}} }
</style></head>
<body>
{{with .Name}}<h1>{{.}}</h1>
{{end}}<p>This sign-in is over. Open the app and sign in again.</p>
</body>
</html>
`))
)

// The policies of the two pages: nothing is loaded from anywhere, and no other page may show them in a frame.
var (
	handOverPolicy = pagePolicy("script-src '" + scriptDigest(handOverScript) + "'")
	sorryPolicy    = pagePolicy("style-src 'unsafe-inline'")
)

func pagePolicy(allowed string) string {
	return "default-src 'none'; " + allowed + "; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
}

// scriptDigest names a script in a page's policy.
func scriptDigest(script string) string {
	digest := sha256.Sum256([]byte(script))
	return "sha256-" + base64.StdEncoding.EncodeToString(digest[:])
}

// returned is what a browser brought back from a company's page.
type returned struct {
	TenantID     string
	State        string
	Code         string
	SAMLResponse string
	Issuer       string
	Declined     bool
}

// onward is where an answer goes on to, and which attempt and connection it was found to belong to. Outcome is what
// became of it. Address is empty for every outcome that ends at the sorry page.
type onward struct {
	Outcome      string
	AttemptID    string
	ConnectionID string
	Address      string
}

// ServeReturn is the page a company's provider sends people back to: GET with a code, or POST with a SAML answer. It
// hands what came to the app that began the sign-in and decides nothing about it: the app sends it with the proof it
// holds, and Check reads it there. Somebody else's browser holds no such proof, so an answer that is sent to it by a
// stranger signs nobody in.
//
// It is mounted at /company/{tenant_id}/return, for a request whose project is known. It writes nothing, so a page
// loaded twice does no harm.
func (s *Service) ServeReturn(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")

	ctx := r.Context()
	project := identity.ProjectOf(ctx)
	back, err := readReturn(w, r)
	if err != nil {
		s.logReturn(ctx, onward{Outcome: returnUnreadable}, err)
		sorryPage(w, project, http.StatusBadRequest)
		return
	}
	on, err := s.onwardOf(ctx, back)
	switch {
	case err != nil:
		on.Outcome = returnFault
		sorryPage(w, project, http.StatusInternalServerError)
	case on.Address == "":
		sorryPage(w, project, http.StatusBadRequest)
	case back.SAMLResponse != "":
		err = handOverPage(w, on.Address)
	default:
		http.Redirect(w, r, on.Address, http.StatusSeeOther)
	}
	s.logReturn(ctx, on, err)
}

// logReturn writes what became of an answer. The state, the code and the answer are in no line.
func (s *Service) logReturn(ctx context.Context, on onward, err error) {
	log := observability.LoggerFor(ctx, s.deps.Log).With(refusal.ProjectID(identity.ProjectOf(ctx).ID),
		zap.String("outcome", on.Outcome), zap.String("attempt_id", on.AttemptID), zap.String("connection_id", on.ConnectionID))
	if on.Outcome == returnFault {
		log.Error("connection_returned", zap.Error(err))
		return
	}
	log.Info("connection_returned", zap.Error(err))
}

// onwardOf finds the attempt an answer belongs to, and the app's address that attempt holds. That address was checked
// against the project's list when the attempt began, and nothing of the request can change it.
//
// An answer nobody asked for is also what somebody brings who starts at their company's own list of apps.
func (s *Service) onwardOf(ctx context.Context, back returned) (onward, error) {
	digest := sha256.Sum256([]byte(back.State))
	a, err := s.deps.Attempts.BySecret(ctx, identity.WayCompany, digest[:])
	if err != nil {
		return onward{}, fmt.Errorf("finding the attempt of an answer: %w", err)
	}
	if a == nil {
		return onward{Outcome: returnUnasked}, nil
	}
	on := onward{AttemptID: a.ID}
	ch, err := readChallenge(*a)
	if err != nil {
		return on, err
	}
	on.ConnectionID = ch.ConnectionID
	conn, err := s.deps.Connections.ByID(ctx, ch.ConnectionID)
	if err != nil {
		return on, fmt.Errorf("reading the connection of an answer: %w", err)
	}
	if conn == nil || conn.TenantID != back.TenantID {
		on.Outcome = returnOtherCompany
		return on, nil
	}
	set, err := readSettings(*conn)
	if err != nil {
		return on, err
	}
	// A provider that says who it is (RFC 9207) must be the one that was asked, or one company's page could pass its
	// own code off as another's.
	if set.OIDC != nil && back.Issuer != "" && back.Issuer != issuerToRead(*set.OIDC) {
		on.Outcome = returnOtherIssuer
		return on, nil
	}
	if on.Address, err = appAddress(ch.ReturnTo, back); err != nil {
		return on, err
	}
	on.Outcome = returnHandedOn
	if back.Declined {
		on.Outcome = returnDeclined
	}
	return on, nil
}

// readReturn reads the few values a company's page may send back, and nothing else of the request. Its errors say what
// is wrong with the request and hold nothing of it.
func readReturn(w http.ResponseWriter, r *http.Request) (returned, error) {
	back := returned{TenantID: r.PathValue("tenant_id")}
	var declined string
	names := map[string]*string{"state": &back.State, "code": &back.Code, "iss": &back.Issuer, "error": &declined}
	query := r.URL.RawQuery
	if r.Method == http.MethodPost {
		names = map[string]*string{"RelayState": &back.State, "SAMLResponse": &back.SAMLResponse}
		var err error
		if query, err = formOf(w, r); err != nil {
			return returned{}, err
		}
	}
	values, err := url.ParseQuery(query)
	if err != nil {
		return returned{}, errors.New("the values that came back cannot be read")
	}
	for name, into := range names {
		if len(values[name]) > 1 {
			return returned{}, errors.New(name + " came back more than once")
		}
		*into = values.Get(name)
	}
	back.Declined = declined != ""

	if back.State == "" || len(back.State) > maxStateBytes {
		return returned{}, errors.New("no state came back, or one that is too long")
	}
	answers := 0
	for _, there := range []bool{back.Code != "", back.SAMLResponse != "", back.Declined} {
		if there {
			answers++
		}
	}
	if answers != 1 {
		return returned{}, errors.New("not exactly one answer came back")
	}
	return back, nil
}

// formOf is the form a page posted, as it was sent.
func formOf(w http.ResponseWriter, r *http.Request) (string, error) {
	kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || kind != "application/x-www-form-urlencoded" {
		return "", errors.New("what was posted is no form")
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxReturnBytes))
	if err != nil {
		return "", fmt.Errorf("reading what was posted: %w", err)
	}
	return string(body), nil
}

// appAddress is where the app that began the sign-in reads the answer. A code goes in the query, as apps on a phone
// and on the web read it. A SAML answer is too long for that and holds the person's details, so it goes after the #,
// which is sent to no server and is in no log. Why a provider said no is its own business: the app is told that it did.
//
// returnTo may be an app's own scheme, so it is kept to the letter. The project's list lets none through that has a #.
func appAddress(returnTo string, back returned) (string, error) {
	if strings.Contains(returnTo, "#") {
		return "", errors.New("the address an attempt comes back to has a fragment")
	}
	if back.SAMLResponse != "" {
		return returnTo + "#" + url.Values{"state": {back.State}, "saml_response": {back.SAMLResponse}}.Encode(), nil
	}
	base, query, _ := strings.Cut(returnTo, "?")
	values, err := url.ParseQuery(query)
	if err != nil {
		return "", errors.New("the query of the address an attempt comes back to cannot be read")
	}
	values.Set("state", back.State)
	if back.Declined {
		values.Set("error", "access_denied")
	} else {
		values.Set("code", back.Code)
	}
	return base + "?" + values.Encode(), nil
}

// handOverPage sends the browser on to the app with a SAML answer. A redirect would do it in one step, but browsers
// and what stands before a server cut addresses that long in a header. Without a script, its link is there to press.
func handOverPage(w http.ResponseWriter, address string) error {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", handOverPolicy)
	// template.URL lets an app's own scheme through, which html/template would else take out.
	to := template.URL(address) //nolint:gosec // G203: the address is the attempt's, taken from the project's own list.
	if err := handOverTemplate.Execute(w, to); err != nil {
		return fmt.Errorf("writing the page that goes on to the app: %w", err)
	}
	return nil
}

// sorryPage tells somebody that this sign-in cannot go on, in one page that is the same for every cause. The cause is
// in the log. It has no link, as it is not known to which app.
func sorryPage(w http.ResponseWriter, p identity.Project, status int) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", sorryPolicy)
	w.WriteHeader(status)
	// What can fail here is the connection to the browser, and then there is nobody left to tell.
	_ = sorryTemplate.Execute(w, p.Look)
}
