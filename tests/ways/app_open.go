//go:build e2e || load

package ways

import (
	"cmp"
	"errors"
	"fmt"
	"net/url"
	"slices"

	"connectrpc.com/connect"
	gojwt "github.com/golang-jwt/jwt/v5"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/refusal"
)

// appAsk is a request of an app that waits for the person on a device to say yes.
type appAsk struct {
	d *Device
	a *App
	b *appBrowser
	// request names it at the service, and at is the page that asks.
	request string
	at      *url.URL
}

// asksFor opens a page of an app and follows the browser to where the product asks about it. Somebody who is inside
// already signs in again, and gets a session of its own.
func (d *Device) asksFor(a *App, path string) (*appAsk, error) {
	if err := d.awake(); err != nil {
		return nil, err
	}
	b := d.browser()
	page, err := b.opens(a.Server.URL + path)
	if err == nil && page.request == "" {
		if _, inside := page.shown(); inside == nil {
			page, err = b.opens(a.signInAt(path))
		}
	}
	if err != nil {
		return nil, err
	}
	if page.request == "" {
		return nil, fmt.Errorf("the product was to ask whether to open it, and the browser is at %s", page.says())
	}
	return &appAsk{d: d, a: a, b: b, request: page.request, at: page.at}, nil
}

// awake renews a session whose token has run out, as an app does before it asks for anything. It fails no test.
func (d *Device) awake() error {
	if d.Access == "" {
		return nil
	}
	var token gojwt.RegisteredClaims
	if _, _, err := gojwt.NewParser().ParseUnverified(d.Access, &token); err != nil {
		return fmt.Errorf("read when a token ends: %w", err)
	}
	if token.ExpiresAt == nil || d.w.Clock.Now().Before(token.ExpiresAt.Time) {
		return nil
	}
	renewed, refused := Try(d.w, d.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: d.Refresh})
	if refused != nil {
		return fmt.Errorf("the session on %q is over: %v, %s (%s)", d.Name, refused.Code, refused.Says, refused.Reason)
	}
	d.w.secret("an access token", renewed.GetAccessToken())
	d.w.secret("a refresh token", renewed.GetRefreshToken())
	d.Access, d.Refresh = renewed.GetAccessToken(), renewed.GetRefreshToken()
	return nil
}

// read is what the page shows of the request. Where only the age of the sign-in is wrong the service refuses to, and
// says what to prove again.
func (q *appAsk) read() (*pb.GetOIDCAuthorizationResponse, *Refusal) {
	return Try(q.d.w, q.d.GetOIDCAuthorization, &pb.GetOIDCAuthorizationRequest{RequestId: q.request})
}

// decides sends what the person said, and returns where the browser goes with it.
func (q *appAsk) decides(revision int64, approve bool) (to string, refused *Refusal) {
	answer, refused := Try(q.d.w, q.d.DecideOIDCAuthorization, q.decision(revision, approve))
	if refused != nil {
		return "", refused
	}
	if at, err := url.Parse(answer.GetRedirectUri()); err == nil && at.Query().Has("code") {
		q.d.w.secret("a code of an app", at.Query().Get("code"))
	}
	return answer.GetRedirectUri(), nil
}

// decision is what the page sends when the person has decided. A request begins at the revision 1.
func (q *appAsk) decision(revision int64, approve bool) *pb.DecideOIDCAuthorizationRequest {
	return &pb.DecideOIDCAuthorizationRequest{RequestId: q.request, ExpectedRevision: cmp.Or(revision, 1), Approve: approve}
}

// follows goes where a decision sends the browser, and ends at a page that sends nobody on.
func (q *appAsk) follows(to string) (appPage, error) {
	r, err := q.b.asks(to, nil, q.at)
	if err != nil {
		return appPage{}, err
	}
	return q.b.leads(r)
}

// lands goes where a decision sends the browser, and returns who the app let in.
func (q *appAsk) lands(to string) (*Inside, error) {
	page, err := q.follows(to)
	if err != nil {
		return nil, err
	}
	shown, err := page.shown()
	if err != nil {
		return nil, fmt.Errorf("%w, and it is at %s", err, page.says())
	}
	i := &Inside{App: q.a, Device: q.d, User: shown.User, Address: shown.Address, Role: shown.Role, shown: shown}
	if gate := q.a.gate.Load(); gate != nil {
		at, err := url.Parse(to)
		if err != nil {
			return nil, fmt.Errorf("read where the browser went: %w", withoutAddress(err))
		}
		i.Token, i.Session = page.given[appGateInside], gate.openedBy(at.Query().Get("code"))
		q.d.w.secret("the cookie of a gate", i.Token)
	} else {
		i.Token = page.given[appInside]
		in, is := q.a.site.at(i.Token)
		if !is {
			return nil, errors.New("the app forgot who it let in")
		}
		i.Session, i.Renews, i.access, i.said = in.id, in.renews, in.access, in.said
	}
	if i.Session == "" || i.Token == "" {
		return nil, errors.New("the app let somebody in and has no session for them")
	}
	return i, nil
}

// ready proves what the app's door asks for, with the keys in the order they were given, until the app may open. A key
// that nothing asked for fails the test.
func (q *appAsk) ready(keys ...Key) *pb.GetOIDCAuthorizationResponse {
	t := q.d.w.T
	t.Helper()
	left := slices.Clone(keys)
	for {
		shown, refused := q.read()
		steps := shown.GetSteps()
		switch {
		case refused != nil && !tooOld(refused):
			t.Fatalf("%s did not open: %v, %s (%s)", q.a.name(), refused.Code, refused.Says, refused.Reason)
		case refused != nil:
			steps = refused.Steps()
		case shown.GetMayOpen():
			if len(left) > 0 {
				t.Fatalf("%s opens and asked for no %s", q.a.name(), keyNames(left))
			}
			return shown
		case len(steps) == 0:
			t.Fatalf("%s does not open on %q: the door says %v, and a line fits: %t", q.a.name(), q.d.Name, shown.GetDoor(), shown.GetFits())
		}
		fits := slices.IndexFunc(left, func(key Key) bool {
			return slices.ContainsFunc(steps, func(step *pb.ProofStep) bool { return stepTakes(step, key) })
		})
		if fits < 0 {
			t.Fatalf("%s asks for %s, and what is left to prove is: %s", q.a.name(), inWords(steps), cmp.Or(keyNames(left), "nothing"))
		}
		q.d.Prove(left[fits])
		left = slices.Delete(left, fits, fits+1)
	}
}

// opens proves what the door asks for, says yes, and wants to be in.
func (q *appAsk) opens(keys ...Key) *Inside {
	t := q.d.w.T
	t.Helper()
	to, refused := q.decides(q.ready(keys...).GetRevision(), true)
	if refused != nil {
		t.Fatalf("%s was not opened: %v, %s (%s)", q.a.name(), refused.Code, refused.Says, refused.Reason)
	}
	i, err := q.lands(to)
	if err != nil {
		t.Fatalf("coming back to %s: %v", q.a.name(), err)
	}
	return i
}

// staysOut wants the app closed: to whoever asks, and to whoever decides all the same.
func (q *appAsk) staysOut() *pb.GetOIDCAuthorizationResponse {
	t := q.d.w.T
	t.Helper()
	shown, refused := q.read()
	switch {
	case tooOld(refused):
		Refused(q.d.w, q.d.DecideOIDCAuthorization, q.decision(0, true), connect.CodeFailedPrecondition, refusal.AppProofTooOld)
		return &pb.GetOIDCAuthorizationResponse{RequestId: q.request, Steps: refused.Steps()}
	case refused != nil:
		t.Fatalf("asking whether %s opens was refused: %v, %s (%s)", q.a.name(), refused.Code, refused.Says, refused.Reason)
	case shown.GetMayOpen():
		t.Fatalf("%s opens on %q as %q, and must not", q.a.name(), q.d.Name, shown.GetAppRole())
	}
	Refused(q.d.w, q.d.DecideOIDCAuthorization, q.decision(shown.GetRevision(), true), connect.CodePermissionDenied, refusal.AppNotOpened)
	return shown
}

// trade is what the app sends for the code it was handed at to. The app itself has not come back yet, or its verifier
// is forgotten.
func (q *appAsk) trade(to string) (url.Values, error) {
	at, err := url.Parse(to)
	if err != nil {
		return nil, fmt.Errorf("read where the browser goes: %w", withoutAddress(err))
	}
	return q.a.site.tradeOf(at.Query().Get("code"), at.Query().Get("state"))
}

// renews sends a renewal token to the service, and checks what it says of the person. It may be used on any goroutine.
func (i *Inside) renews(token string) (appTokens, error) {
	ctx := i.App.w.T.Context()
	got, err := i.App.trades(ctx, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}})
	if err != nil || got.Error != "" {
		return got, err
	}
	said, err := i.App.site.reads(ctx, got.ID, got.Access)
	switch {
	case err != nil:
		return got, err
	case said["sub"] != i.User || said["sid"] != i.Session:
		return got, errors.New("the renewal speaks of another person or another session")
	case said["nonce"] != nil:
		return got, errors.New("the renewal has the nonce of the sign-in")
	case got.Renews == "" || got.Renews == token:
		return got, errors.New("the renewal brought no new renewal token")
	}
	return got, nil
}

// signsOut presses the app's own button to sign out, and returns the page the browser ends at.
func (i *Inside) signsOut() (appPage, error) {
	b := i.Device.browser()
	home, err := url.Parse(i.App.Server.URL + "/")
	if err != nil {
		return appPage{}, fmt.Errorf("read the address of an app: %w", err)
	}
	leave := appSignOut
	if i.App.gate.Load() != nil {
		leave = i.App.gatePath() + appSignOut
	}
	r, err := b.asks(i.App.Server.URL+leave, nil, home)
	if err != nil {
		return appPage{}, err
	}
	i.comes(r)
	return b.leads(r)
}
