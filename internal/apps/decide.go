package apps

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// codeLastsMs is how long the code an app trades can be used. It crosses one redirect, which takes seconds. The rest is
// for two servers whose clocks are up to a minute apart: one makes the code, and the other trades it.
const codeLastsMs = 2 * 60 * 1000

// codePrefix marks a code that an app, or the page that answers a SAML app, trades once.
const codePrefix = "oidcc_"

// noLine is the reason an app did not open for somebody whom the door lets in and no line of access fits.
const noLine = "no_line"

// Shown is what the page that asks a person about an app may show them.
type Shown struct {
	RequestID   string
	Revision    int64
	ClientID    string
	ExpiresAtMs int64
	// ClientName, TenantID and Scopes are empty where the person is a stranger to the app's company.
	ClientName string
	TenantID   string
	Scopes     []string
	// Consent says that the person has to agree to what the app reads.
	Consent bool
	Opening identity.Opening
}

// Authorization returns what the page shows of a request to the person whose session asks.
//
// A refusal is written down here and not only when the person decides, as the page goes no further with one.
func (s *Service) Authorization(ctx context.Context, id string) (Shown, error) {
	provider, err := s.serving(ctx)
	if err != nil {
		return Shown{}, err
	}
	row, app, err := s.pending(ctx, id)
	if err != nil {
		return Shown{}, err
	}
	j, err := s.judge(ctx, row, app, provider)
	if err != nil {
		return Shown{}, err
	}
	userID := identity.CallerOf(ctx).UserID
	if err := s.noteRefused(ctx, row, app, userID, j.Opened.Opening); err != nil {
		return Shown{}, err
	}

	shown := Shown{RequestID: row.ID, Revision: row.Revision, ClientID: row.ClientID, ExpiresAtMs: row.ExpiresAtMs}
	if j.Opened.Door == door.NotAMember {
		shown.Opening.Door = door.NotAMember
		return shown, nil
	}
	shown.ClientName, shown.TenantID = app.Client.Name, app.App.TenantID
	shown.Scopes, shown.Opening = scopesOf(row, app), j.Opened.Opening
	if shown.Consent, err = s.consentNeeded(ctx, userID, row, app); err != nil {
		return Shown{}, err
	}
	return shown, nil
}

// pending returns a request that waits, with its app as it is now. One that never was, one of another project and one
// that is over are answered alike.
func (s *Service) pending(ctx context.Context, id string) (*store.OIDCRequest, *Registered, error) {
	if !isRequestID(id) {
		return nil, nil, requestOver()
	}
	row, err := s.d.Requests.Get(ctx, id)
	if err != nil {
		return nil, nil, fmt.Errorf("reading the request of an app: %w", err)
	}
	if row == nil || row.Status != store.RequestPending || row.RevokedAtMs != 0 || row.ExpiresAtMs <= s.now() {
		return nil, nil, requestOver()
	}
	app, err := s.registered(ctx, row.ClientID)
	if err != nil {
		return nil, nil, fmt.Errorf("reading the app of a request: %w", err)
	}
	if app == nil || app.Client.Disabled || app.Client.Revision != row.ClientRevision {
		return nil, nil, identity.Refuse(connect.CodeFailedPrecondition, refusal.AppRequestChanged,
			"the app changed; start again from it")
	}
	return row, app, nil
}

// isRequestID says whether an id has the form of one that identity.NewID makes.
func isRequestID(id string) bool {
	return len(id) == 32 && strings.Trim(id, "0123456789abcdef") == ""
}

// requestOver refuses a request that nobody can decide any more.
func requestOver() error {
	return identity.Refuse(connect.CodeNotFound, refusal.AppRequestUnknown, "this request is over; start again from the app")
}

// requestChanged refuses a decision about a request that is not as the person read it.
func requestChanged() error {
	return identity.Refuse(connect.CodeAborted, refusal.AppRequestChanged, "this request changed; read it again")
}

// judged is what one person may do with one request.
type judged struct {
	Opened  Opened
	Visitor identity.Visitor
	SinceMs int64
}

// judge asks the door of the app's owner about the caller, for one request.
//
// A sign-in that would open the app if it were newer is a refusal with the steps that make it so. Everything else that
// is in the way is in what is returned, for the page to say.
func (s *Service) judge(ctx context.Context, row *store.OIDCRequest, app *Registered, provider Provider) (judged, error) {
	caller := identity.CallerOf(ctx)
	who, err := s.visitor(ctx, app.App, caller.UserID, caller.SID, caller.Network)
	if err != nil {
		return judged{}, err
	}
	// The token says how somebody came in, and the account what they are now. Neither alone says both.
	if !mayOpenApps(caller.Claims, who.Visitor) || !mayOpenApps(who.Token, who.Visitor) {
		return judged{}, identity.Refuse(connect.CodePermissionDenied, refusal.AppPersonOnly, "this account opens no other apps")
	}
	j := judged{Visitor: who.Visitor, SinceMs: sinceOf(row, provider, s.now())}
	told, err := s.toldOf(ctx, caller, app.App.TenantID)
	if err != nil {
		return judged{}, err
	}
	if !told {
		j.Opened.Door = door.NotAMember
		return j, nil
	}

	j.Opened = Open(app.App, app.Lines, who.Token, who.Visitor, who.Groups, j.SinceMs)
	if !j.Opened.MayOpen && Open(app.App, app.Lines, who.Token, who.Visitor, who.Groups, 0).MayOpen {
		return judged{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.AppProofTooOld,
			"sign in again to open this app").Until(j.Opened.Missing)
	}
	return j, nil
}

// toldOf says whether the caller's session may hear that they have to do with a company. One that opens only companies
// hears of those it can see, and of no other place the person has.
func (s *Service) toldOf(ctx context.Context, caller identity.Caller, tenantID string) (bool, error) {
	if tenantID == "" || !caller.Claims.OpensCompaniesOnly() {
		return true, nil
	}
	places, _, err := s.d.Sessions.Places(ctx, caller.SID)
	if err != nil {
		return false, fmt.Errorf("reading the places of somebody who opens an app: %w", err)
	}
	for _, place := range places {
		if place.TenantID == tenantID {
			return true, nil
		}
	}
	return false, nil
}

// sinceOf returns how old a proof may be for a request: as old as the project lets one be, and no older than the app
// asked for. An app that asks for a sign-in of now gets one made after its request.
func sinceOf(row *store.OIDCRequest, provider Provider, nowMs int64) int64 {
	since := nowMs - provider.SignInMaxAgeSeconds*1000
	switch {
	case row.MaxAgeSec == 0:
		return max(since, row.CreatedAtMs)
	case row.MaxAgeSec > 0:
		return max(since, nowMs-row.MaxAgeSec*1000)
	default:
		return since
	}
}

// scopesOf returns what the app of a request reads of a person. One that speaks SAML asks for nothing by name, and
// learns who they are.
func scopesOf(row *store.OIDCRequest, app *Registered) []string {
	if app.App.Kind == KindSAML {
		return []string{ScopeOpenID}
	}
	return row.Scopes
}

// consentNeeded says whether the person must agree to what the app reads.
func (s *Service) consentNeeded(ctx context.Context, userID string, row *store.OIDCRequest, app *Registered) (bool, error) {
	if row.ForceConsent && app.App.Kind != KindSAML {
		return true, nil
	}
	if !app.Client.RequireConsent {
		return false, nil
	}
	kept, err := s.d.Consents.Get(ctx, userID, row.ClientID)
	if err != nil {
		return false, fmt.Errorf("reading what somebody agreed to for an app: %w", err)
	}
	return !covers(kept, app.Client.Revision, scopesOf(row, app)), nil
}

// covers says whether what somebody agreed to holds for these scopes of the app as it is now.
func covers(kept *store.OIDCConsent, revision int64, scopes []string) bool {
	if kept == nil || kept.ClientRevision != revision {
		return false
	}
	for _, scope := range scopes {
		if !slices.Contains(kept.Scopes, scope) {
			return false
		}
	}
	return true
}

// Decide writes a person's answer to an app's request and returns where the browser goes.
//
// Somebody the app is not open to gets a refusal, whatever they answer: the app is not told that they came.
func (s *Service) Decide(ctx context.Context, id string, wasRevision int64, approve bool) (string, error) {
	provider, err := s.serving(ctx)
	if err != nil {
		return "", err
	}
	row, app, err := s.pending(ctx, id)
	if err != nil {
		return "", err
	}
	if row.Revision != wasRevision {
		return "", requestChanged()
	}
	j, err := s.judge(ctx, row, app, provider)
	if err != nil {
		return "", err
	}
	if !j.Opened.MayOpen {
		if err := s.noteRefused(ctx, row, app, identity.CallerOf(ctx).UserID, j.Opened.Opening); err != nil {
			return "", err
		}
		return "", notOpenNow(j.Opened.Missing)
	}
	if approve {
		return s.approve(ctx, row, app, j)
	}
	return s.deny(ctx, row, app)
}

// noteRefused writes down that an app did not open for somebody, once for each request and person. An app that only
// waits for one more proof is not refused.
//
// The line is in the list of the app's company, except for somebody who has no place there: a company that sends them a
// link must not read in its list that they came, when, and from where. That line is the project's alone, and names the
// company in its details.
func (s *Service) noteRefused(ctx context.Context, row *store.OIDCRequest, app *Registered, userID string, o identity.Opening) error {
	waits := o.Door == "" || o.Door == door.MoreProofNeeded
	if o.MayOpen || (o.Fits && waits) {
		return nil
	}
	why, tenantID := o.Door, app.App.TenantID
	if waits {
		why = noLine
	}
	says := map[string]string{"reason": why}
	if why == door.NotAMember {
		says["tenant_id"], tenantID = tenantID, ""
	}
	details, _ := json.Marshal(says) // never fails: it is made of strings

	return s.d.DB.InTx(ctx, func(ctx context.Context) error {
		news, err := s.d.Requests.SetRefused(ctx, row.ID, userID)
		if err != nil {
			return fmt.Errorf("writing whom an app did not open for: %w", err)
		}
		if !news {
			return nil
		}
		if err := s.d.Events.Audit(ctx, identity.AuditEvent{
			EventType: "app_refused", TenantID: tenantID, Actor: userID, Target: row.ClientID, Details: details,
		}); err != nil {
			return fmt.Errorf("writing to the audit list that an app was refused: %w", err)
		}
		store.After(ctx, func(ctx context.Context) {
			observability.LoggerFor(ctx, s.d.Log).Warn("app refused", refusal.ProjectID(identity.ProjectOf(ctx).ID),
				zap.String("client_id", row.ClientID), zap.String("reason", why))
			s.d.Meters.Refused(ctx, row.ClientID, why)
		})
		return nil
	})
}

// approve writes the code and the app session of an approved request, in one transaction, and returns where the
// browser takes the code.
//
// What was judged is judged again there, with the rows locked. A refusal of that goes to the caller as it is: the page
// then reads the request again.
func (s *Service) approve(ctx context.Context, row *store.OIDCRequest, app *Registered, j judged) (string, error) {
	caller := identity.CallerOf(ctx)
	agrees, err := s.consentNeeded(ctx, caller.UserID, row, app)
	if err != nil {
		return "", err
	}
	code := codePrefix + rand.Text() + rand.Text()
	next, err := s.withCode(ctx, row, app, code)
	if err != nil {
		return "", err
	}

	b := beginning{
		App: app.App, Revision: app.Client.Revision, UserID: caller.UserID, SID: caller.SID, Network: caller.Network,
		Role: j.Opened.AppRole, SinceMs: j.SinceMs,
	}
	proofs := openedBy(app.App, j)
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		held, err := s.hold(ctx, b)
		if err != nil {
			return err
		}
		if err := tellsWho(app.App, b.UserID, held.Address); err != nil {
			return err
		}
		now := s.now()
		session := newSession(held, b, now)
		decided, err := s.d.Requests.Decide(ctx, store.OIDCRequest{
			ID: row.ID, Status: store.RequestApproved, UserID: b.UserID, SessionID: b.SID,
			AMR: amrOf(proofs), AuthTimeSec: authTimeOf(proofs), DecidedAtMs: now,
			CodeHash: digest(code), CodeExpiresAtMs: min(row.ExpiresAtMs, now+codeLastsMs),
			AppSessionID: session.ID, RetainUntilMs: session.ExpiresAtMs,
		}, row.Revision)
		if err != nil {
			return fmt.Errorf("writing that somebody opened an app: %w", err)
		}
		if !decided {
			return requestChanged()
		}
		if err := s.write(ctx, session, held, app.App); err != nil {
			return err
		}
		if !agrees {
			return nil
		}
		if err := s.d.Consents.Put(ctx, store.OIDCConsent{
			ProjectID: identity.ProjectOf(ctx).ID, UserID: b.UserID, ClientID: row.ClientID,
			ClientRevision: app.Client.Revision, Scopes: scopesOf(row, app), GrantedAtMs: now,
		}); err != nil {
			return fmt.Errorf("writing what somebody agreed to for an app: %w", err)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return next, nil
}

// withCode returns where the browser takes a code: to the app, or for an app that speaks SAML to the page of this
// service that makes its answer.
func (s *Service) withCode(ctx context.Context, row *store.OIDCRequest, app *Registered, code string) (string, error) {
	if app.App.Kind == KindSAML {
		page, err := s.onOrigin(ctx, SAMLAnswerPath)
		if err != nil {
			return "", err
		}
		return withQuery(page, url.Values{"code": {code}})
	}
	issuer, err := s.Issuer(ctx)
	if err != nil {
		return "", err
	}
	return Answer(row.RedirectURI, issuer, row.State, code, nil)
}

// tellsWho refuses an app that knows people by an address to somebody who has none it may be told.
func tellsWho(a identity.App, userID, address string) error {
	if a.Kind != KindSAML {
		return nil
	}
	settings, err := samlSettingsOf(a)
	if err != nil {
		return err
	}
	if _, _, named := nameIDOf(settings, userID, address); !named {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.AppNoAddress,
			"this app needs an address, and you have none it may be told")
	}
	return nil
}

// deny writes that somebody the app is open to said no, and returns where the browser goes.
//
// The account is held here as it is for a yes, so that one that was closed or merged away a moment ago decides nothing.
func (s *Service) deny(ctx context.Context, row *store.OIDCRequest, app *Registered) (string, error) {
	next, err := s.denied(ctx, row, app)
	if err != nil {
		return "", err
	}
	caller := identity.CallerOf(ctx)
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		may, err := s.d.Holds.HoldAccount(ctx, caller.UserID)
		if err != nil {
			return fmt.Errorf("holding the account of whoever refuses an app: %w", err)
		}
		if !may {
			return notOpenNow(nil)
		}
		decided, err := s.d.Requests.Decide(ctx, store.OIDCRequest{
			ID: row.ID, Status: store.RequestDenied, UserID: caller.UserID, SessionID: caller.SID,
			DecidedAtMs: s.now(), RetainUntilMs: row.ExpiresAtMs,
		}, row.Revision)
		if err != nil {
			return fmt.Errorf("writing that somebody refused an app: %w", err)
		}
		if !decided {
			return requestChanged()
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return next, nil
}

// SAMLDeclined is the parameter that has the page at SAMLAnswerPath say that the person said no.
const SAMLDeclined = "declined"

// denied returns where the browser goes when somebody says no: back to the app with the word for it. For an app that
// speaks SAML it is a page of this service, and the app is sent nothing: SAML has no word for a no that every app
// understands.
func (s *Service) denied(ctx context.Context, row *store.OIDCRequest, app *Registered) (string, error) {
	if app.App.Kind == KindSAML {
		page, err := s.onOrigin(ctx, SAMLAnswerPath)
		if err != nil {
			return "", err
		}
		return withQuery(page, url.Values{SAMLDeclined: {"true"}})
	}
	issuer, err := s.Issuer(ctx)
	if err != nil {
		return "", err
	}
	return Answer(row.RedirectURI, issuer, row.State, "", &ProtocolError{
		Code: "access_denied", Description: "the human declined",
	})
}

// openedBy returns the proofs that opened the door of an app's owner, of those that are new enough for the app. So an
// app hears of no way that did not count.
func openedBy(a identity.App, j judged) []identity.SessionProof {
	since := j.SinceMs
	if a.FreshSeconds > 0 {
		since = max(since, j.Visitor.NowMs-int64(a.FreshSeconds)*1000)
	}
	v := stricter(a, j.Visitor, since)
	if a.TenantID == "" {
		return door.CountedOwn(v)
	}
	return door.Counted(v)
}

// amrOf returns how somebody proved who they are, in the words of RFC 8176, from the proofs that opened the door. That
// they are two steps is the door's to say: a passkey that was only touched is one.
func amrOf(proofs []identity.SessionProof) []string {
	said := map[string]bool{}
	for _, p := range proofs {
		switch p.Way {
		case identity.WayPassword:
			said["pwd"] = true
		case identity.WayPasskey:
			said["hwk"], said["user"] = true, true
		case identity.WayAuthenticator, identity.WayEmailCode:
			said["otp"] = true
		case identity.WayRecoveryCode:
			said["kba"] = true
		case identity.WayPhoneCode:
			said["otp"], said["sms"] = true, true
		case identity.WayProvider, identity.WayCompany:
			said["fed"] = true
		}
	}
	if door.Two(proofs) {
		said["mfa"] = true
	}
	return slices.Sorted(maps.Keys(said))
}

// isFirstStep says whether a way signs somebody in by itself. An authenticator and a recovery code only come beside one
// that does.
func isFirstStep(way string) bool {
	switch way {
	case identity.WayEmailCode, identity.WayPhoneCode, identity.WayPassword, identity.WayPasskey, identity.WayProvider,
		identity.WayCompany, identity.WayEarlier:
		return true
	default:
		return false
	}
}

// authTimeOf returns when somebody signed in, for an app: the newest of the first steps that opened the door, in
// seconds, or 0 where there is none.
func authTimeOf(proofs []identity.SessionProof) int64 {
	var newest int64
	for _, p := range proofs {
		if isFirstStep(p.Way) {
			newest = max(newest, p.ProvedAtMs)
		}
	}
	return newest / 1000
}
