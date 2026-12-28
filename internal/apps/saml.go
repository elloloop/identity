package apps

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/apps/samlapp"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/samlidp"
)

// How somebody gets into an app that speaks SAML.
//
// The app's request becomes a request like any other, so the same page asks and the same calls decide. What is special
// is the way back: the browser carries the answer to the app in a form. So the page's decision leads to an address of
// this service with a code that is good once, and that address answers with the form.

// samlRequest is what the answer to a SAML app must repeat, as oidc_authorizations.saml keeps it.
type samlRequest struct {
	ID         string `json:"id"`
	RelayState string `json:"relay_state,omitempty"`
	// Browser is the digest of a secret the asking browser holds as a cookie. The answer is given to that browser only.
	Browser string `json:"browser"`
}

// maxRelayStateBytes is how much an app may ask to have back. The standard says 80, and many apps send an address.
const maxRelayStateBytes = 1024

// The two fields a message can be in: what one side asks, and what the other answers.
const (
	samlAsks    = "SAMLRequest"
	samlAnswers = "SAMLResponse"
)

// What a refusal of a SAML app's message is counted as. The words are those an OIDC app is refused with.
const (
	samlUnsigned = "secret"
	samlPassive  = "login_required"
	samlTooMany  = "temporarily_unavailable"
)

// Post is a form a browser is told to send to an app by itself.
type Post struct {
	Action     string
	Field      string
	Value      string
	RelayState string
}

// servingSAML returns how the project serves its apps, or refuses where none of them may speak SAML.
func (s *Service) servingSAML(ctx context.Context) (Provider, error) {
	provider, err := s.d.Settings.Provider(ctx)
	if err != nil {
		return Provider{}, fmt.Errorf("reading how the project serves its apps: %w", err)
	}
	if !provider.On || !provider.SAMLOn {
		return Provider{}, identity.Refuse(connect.CodeNotFound, refusal.AppProviderOff, "this project has no SAML apps")
	}
	return provider, nil
}

// about returns what a SAML app knows this service by, and the key it signs with. The app is the one of clientID where
// tenantID names its company, and else one of the project's own. Without that key nothing is signed: no other one ever
// takes its place.
//
// A company's apps are signed with the company's own key and the project's apps with the project's. Neither stands in
// for the other: an app that checks the certificate alone would then take another owner's answer.
func (s *Service) about(ctx context.Context, tenantID, clientID string) (samlapp.About, samlidp.KeyPair, error) {
	if _, err := s.servingSAML(ctx); err != nil {
		return samlapp.About{}, samlidp.KeyPair{}, err
	}
	var about samlapp.About
	for _, at := range []struct {
		address *string
		path    string
	}{
		{&about.EntityID, SAMLMetaPath}, // The document about it is read at the address it is named by.
		{&about.SSOURL, SAMLSSOPath},
		{&about.SLOURL, SAMLSLOPath},
	} {
		address, err := s.onOrigin(ctx, samlPath(at.path, tenantID, clientID))
		if err != nil {
			return samlapp.About{}, samlidp.KeyPair{}, err
		}
		*at.address = address
	}

	open := s.d.SAMLKeys.Open
	if tenantID != "" {
		open = func(ctx context.Context) (*SAMLKey, error) { return s.openTenantKey(ctx, tenantID) }
	}
	key, err := open(ctx)
	if err != nil || key == nil {
		observability.LoggerFor(ctx, s.d.Log).Error("no SAML key to sign with",
			refusal.ProjectID(identity.ProjectOf(ctx).ID), refusal.TenantID(tenantID), zap.Error(err))
		return samlapp.About{}, samlidp.KeyPair{}, identity.Refuse(connect.CodeUnavailable, refusal.SAMLKeyUnavailable,
			"the key that signs for this app cannot be used")
	}
	about.CertsDER = [][]byte{key.Pair.CertDER}
	if s.now() < key.RetiringUntilMs {
		about.CertsDER = append(about.CertsDER, key.RetiringCertDER)
	}
	return about, key.Pair, nil
}

// SAMLMetadata returns the document a SAML app reads to know this service: with no clientID the one for the project's
// own apps, and with one that of a company's app, switched off or not.
func (s *Service) SAMLMetadata(ctx context.Context, clientID string) ([]byte, error) {
	tenantID := ""
	if clientID != "" {
		app, err := s.samlOfCompany(ctx, clientID)
		if err != nil {
			return nil, err
		}
		if app == nil {
			return nil, identity.Refuse(connect.CodeNotFound, refusal.AppUnknown, "this project has no such SAML app")
		}
		tenantID = app.App.TenantID
	}
	about, _, err := s.about(ctx, tenantID, clientID)
	if err != nil {
		return nil, err
	}
	document, err := samlapp.Metadata(about)
	if err != nil {
		return nil, fmt.Errorf("writing what SAML apps read of the project: %w", err)
	}
	return document, nil
}

// SAMLStart keeps the request of a SAML app, and returns where the browser goes and the secret it must hold to get the
// answer. Until the app and the address for the answer are known to be right, nothing is sent anywhere.
//
// An app may ask to have nobody shown anything. It is told that nobody comes, as this service never answers without the
// person.
func (s *Service) SAMLStart(ctx context.Context, sent samlapp.Sent, network string) (redirect string, refused *Post, browser string, err error) {
	provider, err := s.servingSAML(ctx)
	if err != nil {
		return "", nil, "", err
	}
	if network == "" {
		return "", nil, "", noNetwork()
	}
	var asked samlapp.Asked
	app, err := s.samlTaken(ctx, sent, SAMLSSOPath, func(doc []byte) (samlHead, error) {
		var err error
		asked, err = samlapp.ReadRequest(doc)
		return samlHead{EntityID: asked.EntityID, Destination: asked.Destination, IssuedAtMs: asked.IssuedAtMs}, err
	})
	if err != nil {
		return "", nil, "", err
	}
	acs, registered := acsFor(asked, app.Settings)
	if !registered {
		s.samlRefused(ctx, app, invalidRequest)
		return "", nil, "", noSuchApp()
	}
	if asked.Passive {
		s.samlRefused(ctx, app, samlPassive)
		refused, err = s.samlRefusal(ctx, app.App, acs, asked.ID, sent.RelayState, samlapp.StatusNoPassive)
		return "", refused, "", err
	}

	browser = rand.Text()
	id, err := s.keepSAML(ctx, app, asked, acs, network, samlRequest{
		ID: asked.ID, RelayState: sent.RelayState, Browser: digest(browser),
	})
	if err != nil {
		return "", nil, "", err
	}
	redirect, err = s.askPage(ctx, provider, id)
	if err != nil {
		return "", nil, "", err
	}
	return redirect, nil, browser, nil
}

// keepSAML writes the request of a SAML app as one that waits, and returns its id.
func (s *Service) keepSAML(ctx context.Context, app *samlSender, asked samlapp.Asked, acs, network string, repeats samlRequest) (string, error) {
	saml, err := json.Marshal(repeats)
	if err != nil {
		return "", fmt.Errorf("writing what the answer to a SAML app repeats: %w", err)
	}
	maxAge := int64(-1)
	if asked.Force {
		maxAge = 0
	}
	now := s.now()
	row := store.OIDCRequest{
		ProjectID: identity.ProjectOf(ctx).ID, ID: identity.NewID(), ClientID: app.Client.ID,
		ClientRevision: app.Client.Revision, RedirectURI: acs, MaxAgeSec: maxAge, AMR: []string{},
		CreatedAtMs: now, ExpiresAtMs: now + requestLastsMs, RetainUntilMs: now + requestLastsMs,
		Status: store.RequestPending, Revision: 1, RequesterDigest: requester(app.Client.ID, network), SAML: saml,
	}
	kept, err := s.d.Requests.InsertWithin(ctx, row, s.d.Limits.Requests)
	if err != nil {
		return "", fmt.Errorf("keeping the request of a SAML app: %w", err)
	}
	if !kept {
		s.samlRefused(ctx, app, samlTooMany)
		return "", identity.Refuse(connect.CodeResourceExhausted, refusal.AppRequestsTooMany,
			"too many requests of this app are awaiting a decision; try again in a few minutes")
	}
	return row.ID, nil
}

// samlSender is the SAML app that sent a message.
type samlSender struct {
	*Registered
	Settings SAMLSettings
}

// signs says whether the app is held to sign what it sends.
func (a *samlSender) signs() bool { return a.Settings.CertificatePEM != "" }

// samlHead is what every message of a SAML app says of itself.
type samlHead struct {
	EntityID    string
	Destination string
	IssuedAtMs  int64
}

// samlTaken returns the app a message is from, where the message can be believed: the app is one the address it came to
// takes messages of and is on, it signed the message where it gave a certificate, and the message was made just now and
// for this path of that app. A signature of an app that gave none is not looked at.
//
// read reads the message and keeps what it needs of it. It is run again on what a signature covers, so what it keeps in
// the end is what was signed.
func (s *Service) samlTaken(ctx context.Context, sent samlapp.Sent, path string, read func(doc []byte) (samlHead, error)) (*samlSender, error) {
	if !comesBack(sent.RelayState, maxRelayStateBytes) {
		return nil, badState("RelayState is too long, or is not text")
	}
	doc, err := samlapp.Unpack(sent)
	if err != nil {
		return nil, samlNotTaken(err)
	}
	head, err := read(doc)
	if err != nil {
		return nil, samlNotTaken(err)
	}
	app, err := s.samlNamed(ctx, sent.App, head.EntityID)
	if err != nil {
		return nil, err
	}
	if app.signs() {
		cert, err := samlCertificate(app.Settings.CertificatePEM)
		if err != nil {
			return nil, err
		}
		if doc, err = samlapp.Verify(sent, doc, cert); err != nil {
			s.samlRefused(ctx, app, samlUnsigned)
			return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.AppSecretWrong, samlNotTaken(err).Say)
		}
		if head, err = read(doc); err != nil {
			s.samlRefused(ctx, app, invalidRequest)
			return nil, samlNotTaken(err)
		}
	}
	want, err := s.onOrigin(ctx, samlPath(path, app.App.TenantID, app.Client.ID))
	if err != nil {
		return nil, err
	}
	if err := samlapp.Fresh(head.IssuedAtMs, s.now(), head.Destination, want, app.signs()); err != nil {
		s.samlRefused(ctx, app, invalidRequest)
		return nil, samlNotTaken(err)
	}
	return app, nil
}

// samlNotTaken refuses a message that nobody can be let in or out by. why is a sentence of ours, and repeats nothing of
// the message.
func samlNotTaken(why error) *identity.Refusal {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.AppRequestUnknown, "this request cannot be taken: "+why.Error())
}

// samlNamed returns the app a message names, as the address it came to allows: at the plain address one of the
// project's own apps, and at the address of a company's app that app alone. Every other case is answered alike, one that
// is switched off too, so that nobody learns which it was.
func (s *Service) samlNamed(ctx context.Context, clientID, entityID string) (*samlSender, error) {
	var app *Registered
	var err error
	if clientID == "" {
		app, err = s.samlOwn(ctx, entityID)
	} else {
		app, err = s.samlOfCompany(ctx, clientID)
	}
	if err != nil {
		return nil, err
	}
	if app == nil || app.Client.Disabled {
		return nil, noSuchApp()
	}
	settings, err := samlSettingsOf(app.App)
	if err != nil {
		return nil, err
	}
	// At the plain address it may also have been changed between the two reads.
	if settings.EntityID != entityID {
		return nil, noSuchApp()
	}
	return &samlSender{Registered: app, Settings: settings}, nil
}

// samlOwn returns the project's own SAML app that calls itself by an entity id, or nil.
func (s *Service) samlOwn(ctx context.Context, entityID string) (*Registered, error) {
	named, err := s.d.Apps.BySAMLEntity(ctx, entityID)
	if err != nil {
		return nil, fmt.Errorf("reading which app has a SAML entity id: %w", err)
	}
	if named == nil {
		return nil, nil //nolint:nilnil // Nil is no such app.
	}
	return s.registered(ctx, named.ClientID)
}

// samlOfCompany returns the SAML app of a company that has a client id, or nil.
func (s *Service) samlOfCompany(ctx context.Context, clientID string) (*Registered, error) {
	if !goodClientID(clientID) {
		return nil, nil //nolint:nilnil // Nil is no such app, and nothing is read by a text that is no id.
	}
	app, err := s.registered(ctx, clientID)
	if err != nil || app == nil || app.App.TenantID == "" || app.App.Kind != KindSAML {
		return nil, err
	}
	return app, nil
}

func samlSettingsOf(app identity.App) (SAMLSettings, error) {
	var settings SAMLSettings
	if err := json.Unmarshal(app.SAML, &settings); err != nil {
		return SAMLSettings{}, fmt.Errorf("reading the SAML settings of an app: %w", err)
	}
	return settings, nil
}

// samlCertificate reads the certificate an app signs with. It was checked when the app was saved, so one that cannot be
// read is a fault of ours, and the app's message is not taken without it.
func samlCertificate(text string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(text)))
	if block == nil {
		return nil, errors.New("the certificate of a SAML app is not in PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("reading the certificate of a SAML app: %w", err)
	}
	return cert, nil
}

// samlRefused notes that a message of a SAML app was refused before anybody was asked. As with sentBack, it is in no
// audit list.
func (s *Service) samlRefused(ctx context.Context, app *samlSender, code string) {
	s.requestRefused(ctx, app.Client.ID, code)
}

// acsFor returns where the answer to a request goes: the address it asks for or the place of one, counted from 0, and
// the first where it asks for neither. Only an address the app registered is ever returned.
func acsFor(asked samlapp.Asked, app SAMLSettings) (string, bool) {
	if asked.ACSURL != "" {
		if asked.ACSIndex != "" || !slices.Contains(app.ACSURLs, asked.ACSURL) {
			return "", false
		}
		return asked.ACSURL, true
	}
	index := cmp.Or(asked.ACSIndex, "0")
	for place, address := range app.ACSURLs {
		if strconv.Itoa(place) == index {
			return address, true
		}
	}
	return "", false
}

// SAMLAnswer trades the code of a decided request for the form that lets somebody into the app. It is given once, and
// only to the browser that brought the request: an answer made for one person must not be opened by another's browser.
//
// A code that comes twice ends nothing, as a reload of the page is no theft. It gives no second answer.
func (s *Service) SAMLAnswer(ctx context.Context, code, browser string) (Post, error) {
	var post Post
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		row, err := s.d.Requests.ByCode(ctx, digest(code))
		if err != nil {
			return fmt.Errorf("reading the request of a SAML app: %w", err)
		}
		if row == nil || len(row.SAML) == 0 || row.CodeUsedAtMs != 0 || row.RevokedAtMs != 0 || row.CodeExpiresAtMs <= s.now() {
			return samlOver()
		}
		var asked samlRequest
		if err := json.Unmarshal(row.SAML, &asked); err != nil {
			return fmt.Errorf("reading what the answer to a SAML app repeats: %w", err)
		}
		if subtle.ConstantTimeCompare([]byte(digest(browser)), []byte(asked.Browser)) != 1 {
			return samlOver()
		}
		// It is signed before the code is spent, so that a key that fails spends none.
		made, err := s.samlEntry(ctx, *row, asked)
		if err != nil {
			return err
		}
		spent, err := s.d.Requests.SpendCode(ctx, row.ID, s.now(), "", 0)
		if err != nil {
			return fmt.Errorf("spending the code of a SAML app: %w", err)
		}
		if !spent {
			return samlOver()
		}
		post = made
		return nil
	})
	if err != nil {
		return Post{}, err
	}
	return post, nil
}

// samlOver is the one answer to a code that gives no answer any more, or never did.
func samlOver() error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.AppRequestUnknown,
		"this page is over; start again from the app")
}

// samlEntry makes the form that lets the person of a decided request into the app, from what is true of them now.
func (s *Service) samlEntry(ctx context.Context, row store.OIDCRequest, asked samlRequest) (Post, error) {
	session, err := s.liveSession(ctx, row.AppSessionID, row.ClientID)
	if err != nil {
		return Post{}, err
	}
	if session == nil {
		return Post{}, samlOver()
	}
	app, err := s.registered(ctx, row.ClientID)
	if err != nil {
		return Post{}, err
	}
	if app == nil { // Its sessions end with it, in the same transaction.
		return Post{}, samlOver()
	}
	settings, err := samlSettingsOf(app.App)
	if err != nil {
		return Post{}, err
	}
	who, err := s.known(ctx, app.App, *session)
	if err != nil {
		return Post{}, err
	}
	if who == nil {
		return Post{}, samlOver()
	}
	name, format, named := nameIDOf(settings, session.UserID, who.Address)
	if !named {
		return Post{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.AppNoAddress,
			"this app needs an address, and you have none it may be told")
	}
	about, pair, err := s.about(ctx, app.App.TenantID, row.ClientID)
	if err != nil {
		return Post{}, err
	}
	answer, err := samlapp.Answer(samlapp.Entry{
		EntityID: about.EntityID, Audience: settings.EntityID, ACSURL: row.RedirectURI, InResponseTo: asked.ID,
		NameID: name, Format: format, SessionIndex: session.ID, Attributes: samlAttributes(*who, *session),
		TwoSteps: slices.Contains(row.AMR, "mfa"), SignedInMs: row.AuthTimeSec * 1000,
		NowMs: s.now(), EndsAtMs: session.ExpiresAtMs,
	}, pair)
	if err != nil {
		return Post{}, fmt.Errorf("making the answer to a SAML app: %w", err)
	}
	return samlForm(row.RedirectURI, samlAnswers, answer, asked.RelayState), nil
}

// samlForm is the form that brings a message to an address.
func samlForm(address, field string, message []byte, relayState string) Post {
	return Post{Action: address, Field: field, Value: base64.StdEncoding.EncodeToString(message), RelayState: relayState}
}

// samlAttributes returns what a SAML app is told of somebody. What is empty is left out: SAML has no way to say an
// empty list that every app reads alike. The names are these words, and the app maps them to its own.
func samlAttributes(k known, session identity.AppSession) []samlapp.Attribute {
	var says []samlapp.Attribute
	for _, one := range []struct{ name, value string }{
		{"name", k.Account.Name}, {"email", k.Address}, {"app_role", session.AppRole},
	} {
		if one.value != "" {
			says = append(says, samlapp.Attribute{Name: one.name, Values: []string{one.value}})
		}
	}
	if len(k.Groups) > 0 {
		says = append(says, samlapp.Attribute{Name: "groups", Values: k.Groups})
	}
	return says
}

// nameIDOf returns the name a SAML app knows a person by, and its form. It is false for an app that knows people by
// their address, and somebody who has none that the app's owner knows them by.
func nameIDOf(app SAMLSettings, userID, address string) (name, format string, ok bool) {
	if app.NameID == NameIDAddress {
		return address, samlapp.FormatEmail, address != ""
	}
	return userID, samlapp.FormatPersistent, true
}

// SAMLSignOut takes a SAML app's word that somebody signs out in it, and returns the form that answers the app, or nil
// where the browser goes to the signed-out page: the app gave no address to answer at, or no certificate. An app
// without a certificate cannot prove that a word is its own, and so signs nobody out.
//
// A session that is over already is answered in the same way as one that ends now.
func (s *Service) SAMLSignOut(ctx context.Context, sent samlapp.Sent) (*Post, error) {
	if _, err := s.servingSAML(ctx); err != nil {
		return nil, err
	}
	var leaving samlapp.Leaving
	app, err := s.samlTaken(ctx, sent, SAMLSLOPath, func(doc []byte) (samlHead, error) {
		var err error
		leaving, err = samlapp.ReadLeaving(doc)
		return samlHead{EntityID: leaving.EntityID, Destination: leaving.Destination, IssuedAtMs: leaving.IssuedAtMs}, err
	})
	if err != nil {
		return nil, err
	}
	if !app.signs() {
		return nil, nil //nolint:nilnil // Nil is the signed-out page.
	}
	if leaving.EndsAtMs != 0 && leaving.EndsAtMs <= s.now()-samlapp.SkewMs {
		s.samlRefused(ctx, app, invalidRequest)
		return nil, samlNotTaken(errors.New("the app has taken it back"))
	}
	if err := s.samlLeaves(ctx, app, leaving); err != nil {
		return nil, err
	}
	if app.App.SignOutURL == "" {
		return nil, nil //nolint:nilnil // Nil is the signed-out page.
	}
	about, pair, err := s.about(ctx, app.App.TenantID, app.Client.ID)
	if err != nil {
		return nil, err
	}
	answer, err := samlapp.SignedOut(about.EntityID, app.App.SignOutURL, leaving.ID, s.now(), pair)
	if err != nil {
		return nil, fmt.Errorf("making the answer to a sign-out in a SAML app: %w", err)
	}
	post := samlForm(app.App.SignOutURL, samlAnswers, answer, sent.RelayState)
	return &post, nil
}

// samlLeaves ends what somebody ends by signing out in a SAML app. An app session that is over, or is another app's or
// another person's, ends nothing.
func (s *Service) samlLeaves(ctx context.Context, app *samlSender, leaving samlapp.Leaving) error {
	row, err := s.d.Openings.Get(ctx, leaving.SessionIndex, app.Client.ID)
	if err != nil {
		return fmt.Errorf("reading the app session that a SAML app ends: %w", err)
	}
	if row == nil || row.EndedAtMs != 0 || row.ExpiresAtMs <= s.now() {
		return nil
	}
	name, err := s.samlNameIn(ctx, app, *row)
	if err != nil || name != leaving.NameID {
		return err
	}
	return s.leaves(ctx, row.AppSession, app.Registered)
}

// samlNameIn returns the name a SAML app has for the person of an app session, or "" where there is none. An app that
// is told of ends has the name it is told by, which stays what it was when somebody came in.
func (s *Service) samlNameIn(ctx context.Context, app *samlSender, row store.AppSessionRow) (string, error) {
	if row.Tell != nil {
		return row.Tell.NameID, nil
	}
	who, err := s.known(ctx, app.App, row.AppSession)
	if err != nil || who == nil {
		return "", err
	}
	name, _, _ := nameIDOf(app.Settings, row.UserID, who.Address)
	return name, nil
}

// samlGone makes the signed word to a SAML app that a session ended. It is made new for each try, so it is never too
// old. The app itself may be gone by now: all that the word says is in the row.
func (s *Service) samlGone(ctx context.Context, row store.AppSessionRow) (form, error) {
	about, pair, err := s.about(ctx, row.TenantID, row.ClientID)
	if err != nil {
		return form{}, err
	}
	format := samlapp.FormatEmail
	if row.Tell.NameID == row.UserID {
		format = samlapp.FormatPersistent
	}
	word, err := samlapp.SignOut(samlapp.Gone{
		EntityID: about.EntityID, Destination: row.Tell.URL, NameID: row.Tell.NameID, Format: format,
		SessionIndex: row.ID, NowMs: s.now(),
	}, pair)
	if err != nil {
		return form{}, fmt.Errorf("making the word to a SAML app that a session ended: %w", err)
	}
	return form{Field: samlAsks, Value: base64.StdEncoding.EncodeToString(word)}, nil
}

// samlRefusal makes the form that tells a SAML app that nobody comes.
func (s *Service) samlRefusal(ctx context.Context, app identity.App, acs, requestID, relayState, status string) (*Post, error) {
	about, pair, err := s.about(ctx, app.TenantID, app.ClientID)
	if err != nil {
		return nil, err
	}
	answer, err := samlapp.Refusal(about.EntityID, acs, requestID, status, s.now(), pair)
	if err != nil {
		return nil, fmt.Errorf("making the refusal to a SAML app: %w", err)
	}
	post := samlForm(acs, samlAnswers, answer, relayState)
	return &post, nil
}
