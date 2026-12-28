package connection

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"unicode"
	"unicode/utf8"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/emailaddr"
	"github.com/elloloop/identity/pkg/oauth"
)

// maxAddressBytes is the longest address that is read from an answer.
const maxAddressBytes = 320

// Way is the way this Service proves.
func (s *Service) Way() string { return identity.WayCompany }

// challenge is what an attempt keeps for the answer to match: which connection was asked, and at which version.
// ReturnTo is the app's own address. Nonce and Verifier are for OpenID Connect, and RequestID is SAML's.
type challenge struct {
	ConnectionID string `json:"connection_id"`
	Version      int64  `json:"version"`
	ReturnTo     string `json:"return_to"`
	Nonce        string `json:"nonce,omitempty"`
	Verifier     string `json:"verifier,omitempty"`
	RequestID    string `json:"request_id,omitempty"`
}

// said is what a provider said of a person, in the same words for both protocols. Issuer is who said it, and Subject
// is empty where the provider's name for them does not stay the same.
type said struct {
	Issuer   string
	Subject  string
	Address  string
	TwoSteps bool
	Profile  identity.Profile
}

// profileOf is the name a provider gives a person, in the form every other name is kept. Some providers send only its
// halves, which are joined as those of a company's directory are.
func profileOf(name, given, family string) identity.Profile {
	p := identity.Profile{Name: shownName(name), GivenName: shownName(given), FamilyName: shownName(family)}
	if p.Name == "" {
		p.Name = shownName(p.GivenName + " " + p.FamilyName)
	}
	return p
}

// shownName is a name that others may be shown, or empty: one that breaks the rule for names, and an address or a link,
// which some providers put there. Whoever needs a name asks the person for one.
func shownName(given string) string {
	if strings.Contains(given, "@") || strings.Contains(given, "://") {
		return ""
	}
	name, err := identity.HumanName(given)
	if err != nil {
		return ""
	}
	return name
}

// Ask begins a proof at a company's own page. The page sends people back to this service, which hands the answer on
// to the app, so a company types one address at its provider whatever apps there are.
//
// A connection's id is in what anybody is told of a company's domain, so knowing one is no secret, and beginning at its
// page needs no session. The state is in the page's address alone, and the attempt's id is in no address.
func (s *Service) Ask(ctx context.Context, a identity.ProofAttempt, st identity.Start) (identity.Asked, error) {
	conn, err := s.deps.Connections.ByID(ctx, st.ConnectionID)
	if err != nil {
		return identity.Asked{}, fmt.Errorf("reading the connection a proof begins at: %w", err)
	}
	if conn == nil {
		return identity.Asked{}, refuseNotFound()
	}
	if !companyWayTaken(ctx) {
		return identity.Asked{}, refuseNotTaken()
	}
	if err := s.mayGoThrough(ctx, *conn, a.UserID, a.Use); err != nil {
		return identity.Asked{}, err
	}
	// The answer is sent there, so an address the project did not name would be handed somebody's sign-in.
	allowed, err := s.deps.Returns.Allows(ctx, st.RedirectURI)
	if err != nil {
		return identity.Asked{}, fmt.Errorf("reading where the project lets a sign-in come back to: %w", err)
	}
	if !allowed {
		return identity.Asked{}, identity.Refuse(connect.CodeInvalidArgument, refusal.ConnectionReturnNotAllowed,
			"The address to come back to is not one of this product's.")
	}

	state, err := oauth.GenerateState()
	if err != nil {
		return identity.Asked{}, fmt.Errorf("making the state of a sign-in: %w", err)
	}
	ch := challenge{ConnectionID: conn.ID, Version: conn.Version, ReturnTo: st.RedirectURI}
	page, err := s.pageOf(ctx, *conn, &ch, state, st.Address)
	if err != nil {
		return identity.Asked{}, err
	}
	digest := sha256.Sum256([]byte(state))
	a.SecretSHA256 = digest[:]
	if a.Challenge, err = ch.row(); err != nil {
		return identity.Asked{}, fmt.Errorf("keeping what the answer of a company's page must match: %w", err)
	}
	return identity.Asked{Attempt: a, RedirectURL: page}, nil
}

// pageOf is the address of the company's page for one attempt, whose own values it puts into ch. The hint is the address
// that was typed, so the person need not type it again there.
func (s *Service) pageOf(ctx context.Context, conn identity.SignInConnection, ch *challenge, state, hint string) (string, error) {
	set, err := readSettings(conn)
	if err != nil {
		return "", err
	}
	origin, err := s.deps.Origins.Of(ctx)
	if err != nil {
		return "", fmt.Errorf("reading at which address the project's pages are: %w", err)
	}
	back := returnAddress(origin, conn.TenantID)
	if set.SAML != nil {
		p, err := metadataInUse(*set.SAML)
		if err != nil {
			return "", err
		}
		ch.RequestID = newRequestID()
		return samlPage(p, samlAsk{
			RequestID: ch.RequestID, EntityID: entityID(origin, conn.TenantID), ReturnTo: back,
			RelayState: state, Hint: hint, NowMs: s.now(),
		})
	}

	if ch.Nonce, err = oauth.GenerateState(); err != nil {
		return "", fmt.Errorf("making the nonce of a sign-in: %w", err)
	}
	if ch.Verifier, err = oauth.GenerateCodeVerifier(); err != nil {
		return "", fmt.Errorf("making the verifier of a sign-in: %w", err)
	}
	page, err := s.deps.Issuers.Page(ctx, issuerToRead(*set.OIDC), pageQuery(*set.OIDC, *ch, back, state, hint))
	if err != nil {
		return "", s.failedAtOIDC(ctx, conn, err, false)
	}
	return page, nil
}

// metadataInUse reads the metadata a connection holds. It was read once before it was kept, so what is wrong with it now
// is a fault of this server's and nothing the caller did.
func metadataInUse(set SAMLSettings) (samlProvider, error) {
	p, err := readMetadata(set.MetadataXML)
	if err != nil {
		return samlProvider{}, errors.New("the metadata a connection holds cannot be read: " + err.Error())
	}
	return p, nil
}

// Check reads what a company's page answered and says what it proved: the address it names, on a domain the company
// verified, and the person's account at the provider. A right answer to a draft turns it on when the proof finishes.
//
// It writes nothing about the proof. The same answer sent again is refused by the provider, for a code, and by the
// attempt, which is used once.
func (s *Service) Check(ctx context.Context, a identity.ProofAttempt, answer identity.Answer) (identity.Proven, error) {
	back := answer.Redirect
	if back == nil || (back.Code == "" && back.SAMLResponse == "") {
		return identity.Proven{}, refuseMissing()
	}
	// This comes before anything is parsed or sent: an answer with another attempt's state is somebody else's sign-in.
	digest := sha256.Sum256([]byte(back.State))
	if back.State == "" || subtle.ConstantTimeCompare(digest[:], a.SecretSHA256) != 1 {
		return identity.Proven{}, identity.Refuse(connect.CodeUnauthenticated, refusal.ConnectionAnswerUnasked,
			"This answer belongs to another sign-in. Begin again.")
	}
	ch, err := readChallenge(a)
	if err != nil {
		return identity.Proven{}, err
	}
	conn, err := s.askedAt(ctx, ch, a)
	if err != nil {
		return identity.Proven{}, err
	}
	p, err := s.answered(ctx, conn, a.ID, ch, *back)
	if err != nil {
		return identity.Proven{}, err
	}
	names, err := s.namesOf(ctx, conn, a, p)
	if err != nil {
		return identity.Proven{}, err
	}
	s.works(ctx, conn)
	return identity.Proven{
		Way: identity.WayCompany, Source: lastingID(conn), Names: names, TwoSteps: p.TwoSteps, Profile: p.Profile,
		ProviderRunsAccount: true, Spend: s.finish(conn, a.UserID, subjectIn(names)),
	}, nil
}

// askedAt returns the connection an attempt began at, as long as it is still what it was then and the attempt may still
// go through it.
func (s *Service) askedAt(ctx context.Context, ch challenge, a identity.ProofAttempt) (identity.SignInConnection, error) {
	conn, err := s.deps.Connections.ByID(ctx, ch.ConnectionID)
	if err != nil {
		return identity.SignInConnection{}, fmt.Errorf("reading the connection a proof began at: %w", err)
	}
	if conn == nil || conn.State == StateOff || conn.Version != ch.Version {
		return identity.SignInConnection{}, refuseChanged()
	}
	return *conn, s.mayGoThrough(ctx, *conn, a.UserID, a.Use)
}

// answered reads an answer by the protocol of the connection. One of the other protocol's kind is no answer.
func (s *Service) answered(
	ctx context.Context, conn identity.SignInConnection, attemptID string, ch challenge, back identity.Redirect,
) (said, error) {
	o, err := s.open(conn)
	if err != nil {
		return said{}, err
	}
	switch {
	case o.settings.OIDC != nil && back.Code != "":
		return s.answerOIDC(ctx, o, ch, back.Code)
	case o.settings.SAML != nil && back.SAMLResponse != "":
		return s.answerSAML(ctx, o, attemptID, ch, back.SAMLResponse)
	default:
		return said{}, refuseMissing()
	}
}

// refuseMissing is the refusal of an answer that carries nothing its connection could read.
func refuseMissing() error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.ConnectionAnswerMissing,
		"The answer carries nothing from the company's page.")
}

// namesOf are the names an answer proves. The connection must speak for the domain of the address, and one that is a
// draft must have named whoever tries it.
func (s *Service) namesOf(ctx context.Context, conn identity.SignInConnection, a identity.ProofAttempt, p said) ([]identity.Name, error) {
	address, err := addressName(p.Address)
	if err != nil {
		return nil, err
	}
	c, err := s.deps.Rules.Controller(ctx, address.Domain)
	if err != nil {
		return nil, fmt.Errorf("finding the company of the address a connection named: %w", err)
	}
	rows, err := s.deps.Connections.Of(ctx, conn.TenantID)
	if err != nil {
		return nil, fmt.Errorf("reading the other connections of a company: %w", err)
	}
	if !speaksFor(conn, c, rows) {
		s.logOf(ctx, conn).Info("connection_answer_refused",
			zap.String("attempt_id", a.ID), zap.String("reason", string(refusal.ConnectionOtherDomain)))
		return nil, identity.Refuse(connect.CodePermissionDenied, refusal.ConnectionOtherDomain,
			"The company's sign-in named an address at "+address.Domain+", for which it does not speak.")
	}
	names := provenNames(p, address, *c, lastingID(conn))
	if conn.State != StateDraft {
		return names, nil
	}
	err = s.triedAsThemselves(ctx, a.UserID, names[len(names)-1])
	var refused *identity.Refusal
	if errors.As(err, &refused) {
		s.logOf(ctx, conn).Info("connection_answer_refused",
			zap.String("attempt_id", a.ID), zap.String("reason", string(refused.Reason)))
	}
	return names, err
}

// finish returns what a right answer does in the transaction that finishes its proof. For a draft, that is turning it
// on. For one that is on, it is asking once more that nobody turned it off or changed it since.
//
// That asks for no lock: a sign-in that finished just before the connection went is as good as one a minute earlier,
// and a lock would make everybody who signs in at nine wait for each other. as is the id the provider gave whoever
// answered.
func (s *Service) finish(conn identity.SignInConnection, userID, as string) func(ctx context.Context) error {
	return func(ctx context.Context) error {
		if conn.State == StateDraft {
			return s.turnOn(ctx, conn, userID, as)
		}
		now, err := s.deps.Connections.ByID(ctx, conn.ID)
		if err != nil {
			return fmt.Errorf("reading the connection somebody came in through: %w", err)
		}
		if now == nil || now.State != StateOn || now.Version != conn.Version {
			return refuseChanged()
		}
		store.After(ctx, func(ctx context.Context) {
			// When somebody last came in decides nothing, so it fails nobody's sign-in.
			if err := s.deps.Connections.Used(ctx, conn.ID, s.now(), everyMinute); err != nil {
				s.logOf(ctx, conn).Warn("connection_use_not_written", zap.Error(err))
			}
		})
		return nil
	}
}

// subjectIn is the id a provider gave whoever answered, as the names of the answer have it, or "" where it gave none.
func subjectIn(names []identity.Name) string {
	for _, n := range names {
		if n.Kind == identity.KindCompany {
			return n.Value
		}
	}
	return ""
}

// readChallenge reads what an attempt kept.
func readChallenge(a identity.ProofAttempt) (challenge, error) {
	var ch challenge
	if err := json.Unmarshal(a.Challenge, &ch); err != nil {
		return challenge{}, fmt.Errorf("reading what attempt %s waits for: %w", a.ID, err)
	}
	if ch.ConnectionID == "" || ch.Version == 0 || ch.ReturnTo == "" {
		return challenge{}, fmt.Errorf("attempt %s waits for no company's page", a.ID)
	}
	return ch, nil
}

// row is the challenge as the attempt keeps it.
func (c challenge) row() (json.RawMessage, error) { return json.Marshal(c) }

// addressName reads the one address a provider named, in the form sign-in compares. Its Address is in small letters and
// its Domain as punycode, as every other address is kept.
//
// It must be one bare address: no display name, no comment, no space, nothing a reader cannot see and no second
// address. Nothing is trimmed or repaired, as an address that two readers could read in two ways proves nothing.
func addressName(address string) (identity.Name, error) {
	if len(address) > maxAddressBytes || !utf8.ValidString(address) ||
		strings.ContainsFunc(address, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return identity.Name{}, refuseAddress()
	}
	parsed, err := mail.ParseAddress(address)
	if err != nil || parsed.Address != address {
		return identity.Name{}, refuseAddress()
	}
	value, isMailbox := emailaddr.Mailbox(address)
	if !isMailbox {
		return identity.Name{}, refuseAddress()
	}
	mailbox, _, _ := strings.Cut(address, "@")
	_, domain, _ := strings.Cut(value, "@")
	return identity.Name{
		Kind: identity.KindEmail, Value: value, Address: strings.ToLower(mailbox) + "@" + domain, Domain: domain,
	}, nil
}

// refuseAddress is the refusal of a provider that names no address that can be used.
func refuseAddress() error {
	return identity.Refuse(connect.CodePermissionDenied, refusal.ConnectionAddressUnusable,
		"The company's sign-in named no address that can be used. Its admins can set that up.")
}

// provenNames are the names a right answer proves: the person's account at the provider, which stays theirs when the
// company gives them another address, and then the address, whose value is under the domain an alias stands for. The
// account comes first because the first name that somebody holds says whose the proof is.
//
// The issuer is part of the account's value. A connection keeps its id when the company moves to another provider, and
// there the same subject is somebody else.
func provenNames(p said, address identity.Name, c identity.Controller, source string) []identity.Name {
	mailbox, _, _ := strings.Cut(address.Value, "@")
	address.Value = mailbox + "@" + c.Domain
	if p.Subject == "" {
		return []identity.Name{address}
	}
	return []identity.Name{{
		Kind: identity.KindCompany, Source: source, Value: p.Issuer + " " + p.Subject,
		Address: address.Address, Domain: address.Domain,
	}, address}
}
