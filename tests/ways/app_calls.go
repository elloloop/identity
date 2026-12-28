//go:build e2e || load

package ways

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/apps"
)

// callsOfOneServer is how many calls an app makes from one address before the next is from another. An app has as many
// servers as it needs, and the service takes only so many calls a minute from one address.
const callsOfOneServer = 25

// errAppAway is a call of an app to the service while the service is away from it.
var errAppAway = errors.New("the service does not answer")

// appWay is the way from an app's server, or from its gate, to the service.
type appWay struct{ a *App }

// RoundTrip sends a call to the service from the address of one of the app's servers, and counts it.
func (o appWay) RoundTrip(r *http.Request) (*http.Response, error) {
	if o.a.away.Load() {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, errAppAway
	}
	out := r.Clone(r.Context())
	out.Header.Set("X-Forwarded-For", o.a.callsFrom(r.URL.Path))
	return o.a.w.transport(nil).RoundTrip(out)
}

// callsFrom counts a call to a path, and returns the address it comes from.
func (a *App) callsFrom(path string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.made%callsOfOneServer == 0 {
		a.network = a.w.newNetwork()
	}
	a.made++
	a.calls[path]++
	return a.network
}

// callsTo is how often the app or its gate asked a path of the service.
func (a *App) callsTo(path string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.calls[path]
}

// atService is an address of the product the app signs people in with.
func (a *App) atService(path string) string { return "https://" + a.product.Host + path }

// issuer is who signs what an app that speaks OpenID Connect is told.
func (a *App) issuer() string { return a.atService(apps.IssuerPath) }

// caller makes the calls of the app's server.
func (a *App) caller() *http.Client {
	return &http.Client{Transport: appWay{a}, Timeout: answersWithin, CheckRedirect: staysThere}
}

// asksService makes one call, and returns the status and what was answered.
func (a *App) asksService(r *http.Request) (int, []byte, error) {
	res, err := a.caller().Do(r)
	if err != nil {
		return 0, nil, fmt.Errorf("ask the service: %w", withoutAddress(err))
	}
	defer func() { _ = res.Body.Close() }()
	text, err := io.ReadAll(res.Body)
	if err != nil {
		return 0, nil, fmt.Errorf("read what the service answers: %w", err)
	}
	return res.StatusCode, text, nil
}

// fetches reads something the service publishes to everybody.
func (a *App) fetches(ctx context.Context, path string) ([]byte, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, a.atService(path), http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("ask for %s: %w", path, err)
	}
	status, text, err := a.asksService(r)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("the service answers for %s with status %d", path, status)
	}
	return text, nil
}

// appTokens is what the token endpoint answers, in the words of RFC 6749.
type appTokens struct {
	Access string `json:"access_token"`
	Kind   string `json:"token_type"`
	Renews string `json:"refresh_token"`
	Lasts  int    `json:"expires_in"`
	ID     string `json:"id_token"`
	Scope  string `json:"scope"`
	Error  string `json:"error"`
	Says   string `json:"error_description"`
}

// trades sends a grant to the token endpoint with the app's own secret. A refusal is in the answer and no error.
func (a *App) trades(ctx context.Context, grant url.Values) (appTokens, error) {
	known := a.known.Load()
	return a.tradesWith(ctx, known.secret, grant)
}

// tradesWith is trades with another secret.
func (a *App) tradesWith(ctx context.Context, secret string, grant url.Values) (appTokens, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, a.atService(apps.TokenPath), strings.NewReader(grant.Encode()))
	if err != nil {
		return appTokens{}, fmt.Errorf("ask for tokens: %w", err)
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Authorization", a.credential(secret))
	status, text, err := a.asksService(r)
	if err != nil {
		return appTokens{}, err
	}
	var got appTokens
	if err := json.Unmarshal(text, &got); err != nil {
		return appTokens{}, fmt.Errorf("read the tokens of an answer with status %d: %w", status, err)
	}
	if (status == http.StatusOK) != (got.Error == "" && got.Access != "") {
		return appTokens{}, fmt.Errorf("status %d goes with the error %q", status, got.Error)
	}
	for what, token := range map[string]string{
		"an app's access token": got.Access, "an app's renewal token": got.Renews, "an app's ID token": got.ID,
	} {
		if token != "" {
			a.w.secret(what, token)
		}
	}
	return got, nil
}

// credential is the header an app proves itself with. Each half is escaped first, as RFC 6749 wants it.
func (a *App) credential(secret string) string {
	both := url.QueryEscape(a.known.Load().id) + ":" + url.QueryEscape(secret)
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(both))
}

// profile asks who an access token is for, and returns the status and the answer.
func (a *App) profile(ctx context.Context, access string) (status int, text string, err error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, a.atService(apps.UserInfoPath), http.NoBody)
	if err != nil {
		return 0, "", fmt.Errorf("ask for a profile: %w", err)
	}
	r.Header.Set("Authorization", "Bearer "+access)
	status, body, err := a.asksService(r)
	return status, string(body), err
}

// asksAbout asks whether a session of the app is still open, for a browser in a network, as a gate does.
func (a *App) asksAbout(session, network string) (*pb.CheckAppAccessResponse, *Refusal) {
	return a.asksAboutWith(a.known.Load().secret, session, network)
}

// asksAboutWith is asksAbout with another secret.
func (a *App) asksAboutWith(secret, session, network string) (*pb.CheckAppAccessResponse, *Refusal) {
	service := a.w.client(a.product.Host, oneHeader("Authorization", a.credential(secret)))
	return Try(a.w, service.CheckAppAccess, &pb.CheckAppAccessRequest{AppSessionId: session, ClientAddress: network})
}
