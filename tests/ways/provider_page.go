//go:build e2e || load

package ways

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"sync"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// signedInAs is the cookie by which a page knows which account the browser is signed in with there.
const signedInAs = "signed-in-as"

// loginPage is the page of a server that signs people in, and the browsers that are signed in at it.
type loginPage struct {
	w      *World
	server *Server
	// browser is that of everybody who comes here. It keeps no cookie and no connection from one visit to the next, so
	// nobody finds anything of another in it.
	browser *http.Client
	mu      sync.Mutex
	// inside are the accounts that are signed in, by the browser's cookie.
	inside map[string]Account
}

func newLoginPage(w *World) *loginPage {
	return &loginPage{w: w, browser: w.Outside.browser(), inside: map[string]Account{}}
}

// opens puts the server up under a name.
func (l *loginPage) opens(host string, handler http.Handler) {
	l.w.T.Helper()
	l.server = l.w.Outside.Serve(host, handler)
}

// browser opens pages at the servers outside. It goes nowhere by itself: what a page sends it on with is what a journey
// looks at.
func (o *Outside) browser() *http.Client {
	at := o.Allowed[0].Addr().String()
	return &http.Client{
		Timeout: answersWithin,
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{RootCAs: o.Roots, MinVersion: tls.VersionTLS12},
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				_, port, err := net.SplitHostPort(address)
				if err != nil {
					return nil, err
				}
				var dialer net.Dialer
				return dialer.DialContext(ctx, network, net.JoinHostPort(at, port))
			},
		},
		CheckRedirect: staysThere,
	}
}

// staysThere keeps a browser from following a redirect.
func staysThere(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// visit opens a page as an account that is signed in there, and agrees to go on. It returns where the page sends the
// browser, and what it sends with it. The account is taken as it is at this moment. A page that sends nobody on fails
// the test.
func (l *loginPage) visit(a *Account, page string) (to string, sent url.Values) {
	t := l.w.T
	t.Helper()
	account := *a
	account.Claims = maps.Clone(a.Claims)
	cookie := rand.Text()
	l.mu.Lock()
	l.inside[cookie] = account
	l.mu.Unlock()

	r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, page, http.NoBody)
	if err != nil {
		t.Fatalf("no browser can open the page it is sent to at %s: %v", l.server.Name, withoutAddress(err))
	}
	r.Header.Set("Cookie", signedInAs+"="+cookie)
	res, err := l.browser.Do(r)
	if err != nil {
		t.Fatalf("the page of %s does not answer: %v", l.server.Name, withoutAddress(err))
	}
	defer func() { _ = res.Body.Close() }()
	to, sent, err = sentOn(res)
	if err != nil {
		t.Fatalf("the page of %s sends nobody back: %v", l.server.Name, err)
	}
	return to, sent
}

// signedIn is the account a browser is signed in with here.
func (l *loginPage) signedIn(r *http.Request) (Account, bool) {
	cookie, err := r.Cookie(signedInAs)
	if err != nil {
		return Account{}, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	account, there := l.inside[cookie.Value]
	return account, there
}

// answers writes JSON.
func (l *loginPage) answers(w http.ResponseWriter, status int, body any) {
	written, err := json.Marshal(body)
	if err != nil {
		l.fails(w, fmt.Errorf("writing an answer: %w", err))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(written) // What can fail is the connection, and then nobody is left to tell.
}

// fails tells the test that this server cannot do what it must, and the caller that something is wrong with it.
func (l *loginPage) fails(w http.ResponseWriter, err error) {
	l.w.T.Errorf("the server at %s: %v", l.server.Name, err)
	http.Error(w, "this server cannot do that", http.StatusInternalServerError)
}

// mostOfAPage is how much of a page that is no answer is shown when a test fails.
const mostOfAPage = 200

// sentOn reads where a page sends the browser on to, and with what: by a redirect, or by a form that posts itself.
func sentOn(res *http.Response) (to string, sent url.Values, err error) {
	switch res.StatusCode {
	case http.StatusFound, http.StatusSeeOther:
		at, err := res.Location()
		if err != nil {
			return "", nil, fmt.Errorf("reading where it leads: %w", withoutAddress(err))
		}
		sent = at.Query()
		at.RawQuery = ""
		return at.String(), sent, nil
	case http.StatusOK:
		return postedOn(res.Body)
	default:
		says, err := io.ReadAll(io.LimitReader(res.Body, mostOfAPage))
		if err != nil {
			return "", nil, fmt.Errorf("reading what it says with status %d: %w", res.StatusCode, err)
		}
		return "", nil, fmt.Errorf("it answers with status %d: %s", res.StatusCode, bytes.TrimSpace(says))
	}
}

// postedOn reads the form of a page that posts itself.
func postedOn(page io.Reader) (to string, sent url.Values, err error) {
	top, err := html.Parse(page)
	if err != nil {
		return "", nil, fmt.Errorf("reading the page: %w", err)
	}
	sent = url.Values{}
	for n := range top.Descendants() {
		switch n.DataAtom {
		case atom.Form:
			to = valueOf(n, "action")
		case atom.Input:
			sent.Add(valueOf(n, "name"), valueOf(n, "value"))
		}
	}
	if to == "" {
		return "", nil, errors.New("the page has no form that leads anywhere")
	}
	return to, sent, nil
}

// valueOf is an attribute of an element of a page, and empty where it has none.
func valueOf(n *html.Node, attribute string) string {
	for _, a := range n.Attr {
		if a.Key == attribute {
			return a.Val
		}
	}
	return ""
}

// postsItself is a page with a form that its script posts as soon as the page is there.
var postsItself = template.Must(template.New("").Parse(`<!doctype html><title>Signing in</title>
<form method="post" action="{{.To}}">
{{range $name, $values := .Sent}}{{range $values}}<input type="hidden" name="{{$name}}" value="{{.}}">
{{end}}{{end}}</form>
<script>document.forms[0].submit()</script>
`))

// sendOn answers with a page that posts what it is given to an address, as a server does whose answer is too long for a
// redirect.
func sendOn(w http.ResponseWriter, to string, sent url.Values) error {
	var page bytes.Buffer
	if err := postsItself.Execute(&page, map[string]any{"To": to, "Sent": sent}); err != nil {
		return fmt.Errorf("writing the page that goes on: %w", err)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = page.WriteTo(w) // What can fail is the connection, and then nobody is left to tell.
	return nil
}

// withoutAddress is what went wrong with a call, without the address it went to, which may hold what must be printed
// nowhere.
func withoutAddress(err error) error {
	var call *url.Error
	if errors.As(err, &call) {
		return call.Err
	}
	return err
}

// appOf is where the app of a product is. Browsers are sent back to it.
func (w *World) appOf(productID string) string {
	w.T.Helper()
	for _, p := range append(w.hosting().all(), w.Product) {
		if p != nil && p.ID == productID {
			return "https://app." + site(p.Name)
		}
	}
	w.T.Fatalf("the World has no product %q, so it is not known where its app is", productID)
	return ""
}
