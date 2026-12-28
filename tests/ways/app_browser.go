//go:build e2e || load

package ways

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/elloloop/identity/internal/apps"
)

// appNetworkHeader says which network a browser stands in. Every browser of a World calls the servers outside from one
// address of this machine, so their servers take this for the address of the connection.
const appNetworkHeader = "Ways-Network"

// appHops is more than any way into an app has: to the app, to the product, back, and to the page that was asked for.
const appHops = 10

// appBrowsers are the browsers of the devices that opened an app, an *appBrowser by *Device.
var appBrowsers sync.Map

// appBrowser is the browser of one device. It opens the pages of apps and of the product, keeps the cookies of both,
// and keeps no page.
type appBrowser struct {
	d *Device
	// client keeps cookies. bare sends only what a request brings, as one with the cookies of another moment does.
	client, bare *http.Client
	outside      http.RoundTripper
}

// browser is the device's own. Every app the device opens is opened in it, as one browser may be inside several.
func (d *Device) browser() *appBrowser {
	if known, has := appBrowsers.Load(d); has {
		return known.(*appBrowser)
	}
	jar, _ := cookiejar.New(nil) // It never fails without options.
	b := &appBrowser{d: d, outside: d.w.Outside.browser().Transport}
	b.client = &http.Client{Transport: b, Jar: jar, Timeout: answersWithin, CheckRedirect: staysThere}
	b.bare = &http.Client{Transport: b, Timeout: answersWithin, CheckRedirect: staysThere}
	kept, others := appBrowsers.LoadOrStore(d, b)
	if !others {
		d.w.T.Cleanup(func() { appBrowsers.Delete(d) })
	}
	return kept.(*appBrowser)
}

// RoundTrip sends a request to the service where it is for a product, and else to the server outside.
func (b *appBrowser) RoundTrip(r *http.Request) (*http.Response, error) {
	if b.ofTheService(r.URL.Host) {
		return b.d.w.transport(b.d).RoundTrip(r)
	}
	out := r.Clone(r.Context())
	out.Header.Set(appNetworkHeader, b.d.Network)
	return b.outside.RoundTrip(out)
}

// ofTheService says whether a host is where a product signs people in.
func (b *appBrowser) ofTheService(host string) bool {
	return slices.ContainsFunc(b.d.w.hosting().all(), func(p *Product) bool { return p.Host == host })
}

// appPage is where a browser arrived.
type appPage struct {
	at     *url.URL
	status int
	header http.Header
	text   string
	// given are the cookies that were set on the way here, by name. Another tab of the same browser may have set others
	// since.
	given map[string]string
	// request is set, and nothing else but at and given, where the product asks somebody whether to open an app. A
	// person decides there, so no browser goes on by itself.
	request string
}

// asks is a request as a browser makes it when somebody opens a page. fields are those of a form, and nil where the
// page is only opened. from is the page they come from, and nil for an address they typed.
func (b *appBrowser) asks(address string, fields url.Values, from *url.URL) (*http.Request, error) {
	method, body := http.MethodGet, io.Reader(http.NoBody)
	if fields != nil {
		method, body = http.MethodPost, strings.NewReader(fields.Encode())
	}
	r, err := http.NewRequestWithContext(b.d.w.T.Context(), method, address, body)
	if err != nil {
		return nil, fmt.Errorf("open an address: %w", withoutAddress(err))
	}
	r.Header.Set("Accept", "text/html")
	r.Header.Set("Sec-Fetch-Mode", "navigate")
	r.Header.Set("Sec-Fetch-Dest", "document")
	switch {
	case from == nil:
		r.Header.Set("Sec-Fetch-Site", "none")
	case from.Host == r.URL.Host:
		r.Header.Set("Sec-Fetch-Site", "same-origin")
	default:
		r.Header.Set("Sec-Fetch-Site", "cross-site")
	}
	if fields != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if from != nil {
			r.Header.Set("Origin", from.Scheme+"://"+from.Host)
		}
	}
	return r, nil
}

// sends makes one request and reads the page that answers it.
func (b *appBrowser) sends(client *http.Client, r *http.Request) (appPage, error) {
	res, err := client.Do(r)
	if err != nil {
		return appPage{}, fmt.Errorf("open a page of %s: %w", r.URL.Host, withoutAddress(err))
	}
	defer func() { _ = res.Body.Close() }()
	text, err := io.ReadAll(res.Body)
	if err != nil {
		return appPage{}, fmt.Errorf("read a page of %s: %w", r.URL.Host, err)
	}
	given := map[string]string{}
	for _, cookie := range res.Cookies() {
		given[cookie.Name] = cookie.Value
	}
	return appPage{at: r.URL, status: res.StatusCode, header: res.Header, text: string(text), given: given}, nil
}

// opens opens an address somebody typed or was sent, and ends where leads does.
func (b *appBrowser) opens(address string) (appPage, error) {
	r, err := b.asks(address, nil, nil)
	if err != nil {
		return appPage{}, err
	}
	return b.leads(r)
}

// leads makes a request and goes where each page sends the browser on: by a redirect, or by a form that posts itself.
// It ends at a page that sends nobody on, and before the page of the product that asks about an app.
func (b *appBrowser) leads(r *http.Request) (appPage, error) {
	given := map[string]string{}
	for range appHops {
		page, err := b.sends(b.client, r)
		if err != nil {
			return appPage{}, err
		}
		maps.Copy(given, page.given)
		page.given = given
		next, on, err := b.next(page)
		if err != nil {
			return appPage{}, err
		}
		if !on {
			return page, nil
		}
		if request := next.URL.Query().Get("request_id"); request != "" && next.URL.Path == apps.SignInPath && b.ofTheService(next.URL.Host) {
			return appPage{at: next.URL, given: given, request: request}, nil
		}
		r = next
	}
	return appPage{}, fmt.Errorf("a browser was sent on %d times and arrived nowhere, last at %s", appHops, r.URL.Host)
}

// next is what the browser does with a page by itself, and whether it does anything.
func (b *appBrowser) next(page appPage) (r *http.Request, on bool, err error) {
	switch page.status {
	case http.StatusFound, http.StatusSeeOther:
		to, err := page.at.Parse(page.header.Get("Location"))
		if err != nil {
			return nil, false, fmt.Errorf("read where %s sends a browser: %w", page.at.Host, withoutAddress(err))
		}
		r, err = b.asks(to.String(), nil, page.at)
		return r, err == nil, err
	case http.StatusOK:
		if !strings.Contains(page.text, "document.forms[0].submit(") {
			return nil, false, nil
		}
		to, fields, err := postedOn(strings.NewReader(page.text))
		if err != nil {
			return nil, false, fmt.Errorf("read the form of %s: %w", page.at.Host, err)
		}
		address, err := page.at.Parse(to)
		if err != nil {
			return nil, false, fmt.Errorf("read where the form of %s leads: %w", page.at.Host, withoutAddress(err))
		}
		r, err = b.asks(address.String(), fields, page.at)
		return r, err == nil, err
	default:
		return nil, false, nil
	}
}

// says is a page in the few words a failure needs: where it is, its status and what it begins with. An address may hold
// a code, so only its host and path are in it.
func (p appPage) says() string {
	if p.request != "" {
		return "the product's page that asks whether to open an app"
	}
	text := strings.Join(strings.Fields(p.text), " ")
	if len(text) > mostOfAPage {
		text = text[:mostOfAPage]
	}
	return fmt.Sprintf("%s%s with status %d: %s", p.at.Host, p.at.Path, p.status, text)
}

// appShown is the page of every app and every tool: where it is, and who it takes the person for.
type appShown struct {
	Path    string `json:"path"`
	User    string `json:"user"`
	Name    string `json:"name"`
	Address string `json:"address"`
	Role    string `json:"role"`
}

// errNoAppPage is a page that is none of an app's.
var errNoAppPage = errors.New("this is not the page of an app with somebody inside")

// shown reads the page of an app.
func (p appPage) shown() (appShown, error) {
	var who appShown
	if p.status != http.StatusOK {
		return appShown{}, errNoAppPage
	}
	if err := json.Unmarshal([]byte(p.text), &who); err != nil || who.User == "" {
		return appShown{}, errNoAppPage
	}
	return who, nil
}
