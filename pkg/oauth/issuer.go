package oauth

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"

	"github.com/elloloop/identity/pkg/netguard"
)

// Why a sign-in at a provider failed, beside ErrCodeExchangeFailed and ErrIdentityVerification, for a caller who has to
// tell a set-up that is broken from an answer that is bad. An error may be both ErrCodeExchangeFailed and one of these.
var (
	// ErrClientRefused is a provider that does not take the client's id or secret, or a client that has none to send.
	ErrClientRefused = errors.New("oauth: the provider refused the client")
	// ErrUnreachable is a provider that did not answer, answered with trouble of its own, or whose description or keys
	// cannot be read.
	ErrUnreachable = errors.New("oauth: the provider could not be reached")
	// ErrExpired is a token whose time is over.
	ErrExpired = errors.New("oauth: the token's time is over")
)

// errNoClient is a provider that was set up without the id or the secret of a client.
var errNoClient = fmt.Errorf("%w: %w: client credentials not configured", ErrCodeExchangeFailed, ErrClientRefused)

// IssuersConfig is what an Issuers needs. All of it may be left out. The addresses it asks come from whoever set a
// provider up, so an HTTPClient that is given must refuse those inside the caller's own network, as the one it has
// without does. CheckURL refuses an address before it is asked or handed to a browser; without one, only https addresses
// are taken.
type IssuersConfig struct {
	HTTPClient     *http.Client
	CheckURL       func(address string) error
	DescriptionTTL time.Duration
	KeysTTL        time.Duration
	Now            func() time.Time
}

// Issuers speaks OpenID Connect with any provider, known by its issuer alone. It keeps what it read of each provider
// for a time, and serves all of them, so one is enough for a server. NewOIDC is for a provider that is known when the
// server starts, and returns an Identity; Issuers returns the claims as they are.
type Issuers struct {
	cfg     IssuersConfig
	mu      sync.Mutex
	of      map[string]*issuerEntry
	reading map[string]*issuerReading
}

// issuerEntry is what is kept of one issuer. It never changes: a description that is read again makes a new one.
type issuerEntry struct {
	doc    *oidcDiscoveryDocument
	readAt time.Time
	keys   *jwksCache
}

// issuerReading is a description on its way, for whoever needs it meanwhile. With left, the caller who asked for it
// went away before it was there, which says nothing of the issuer.
type issuerReading struct {
	done  chan struct{}
	entry *issuerEntry
	err   error
	left  bool
}

const (
	// mostIssuers is how many issuers are kept at once. Anybody who may set a provider up can name a new one.
	mostIssuers = 1000
	// servesUnread is for how long a description serves while a newer one cannot be read.
	servesUnread = 24 * time.Hour
	// clockSkew is how far ahead an issuer's clock may be.
	clockSkew = 2 * time.Minute
)

// NewIssuers returns an Issuers with an hour for what cfg leaves out.
func NewIssuers(cfg IssuersConfig) *Issuers {
	if cfg.HTTPClient == nil {
		var public *netguard.Policy
		cfg.HTTPClient = public.NewHTTPClient(10 * time.Second)
	}
	if cfg.CheckURL == nil {
		cfg.CheckURL = func(address string) error { return netguard.ValidateHTTPSURL(address, "address") }
	}
	if cfg.DescriptionTTL == 0 {
		cfg.DescriptionTTL = time.Hour
	}
	if cfg.KeysTTL == 0 {
		cfg.KeysTTL = time.Hour
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Issuers{cfg: cfg, of: map[string]*issuerEntry{}, reading: map[string]*issuerReading{}}
}

// Page returns the address of the issuer's sign-in page with a query added to it.
func (s *Issuers) Page(ctx context.Context, issuer string, query url.Values) (string, error) {
	e, err := s.entry(ctx, issuer, false)
	if err != nil {
		return "", err
	}
	return buildAuthorizationURL(e.doc.AuthorizationEndpoint, query)
}

// Redeem swaps a code for the issuer's ID token, verifies it and returns its claims as they are. What an address or a
// name among them is worth is the caller's to say. A number among them is a json.Number, so that an id made of digits is
// not rounded.
//
// The nonce is the one the caller sent the person to the issuer with, and p holds the verifier of that same time. Without
// either, somebody else's code would do, so they are not optional here. No error holds the code, the secret, the token
// or what the issuer wrote.
func (s *Issuers) Redeem(ctx context.Context, issuer, clientID, clientSecret, nonce string, p ExchangeParams) (map[string]any, error) {
	if nonce == "" || p.CodeVerifier == "" {
		return nil, errors.New("oauth: a code is only redeemed with the nonce and the code verifier it was asked for with")
	}
	if p.Code == "" {
		return nil, fmt.Errorf("%w: missing authorization code", ErrCodeExchangeFailed)
	}
	e, err := s.entry(ctx, issuer, false)
	if err != nil {
		return nil, err
	}
	tr, err := oidcTokenExchange(ctx, s.cfg.HTTPClient, e.doc.TokenEndpoint, codeExchangeForm(clientID, clientSecret, p))
	if err != nil {
		return nil, err
	}
	tok, payload, err := s.verified(ctx, e, tr.IDToken)
	if err != nil {
		return nil, err
	}
	if err := checkIDToken(tok, issuer, clientID, s.cfg.Now()); err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(tokenNonce(tok)), []byte(nonce)) != 1 {
		return nil, fmt.Errorf("%w: the token is for another sign-in", ErrIdentityVerification)
	}
	claims := map[string]any{}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	if err := dec.Decode(&claims); err != nil {
		return nil, fmt.Errorf("%w: the token's claims cannot be read", ErrIdentityVerification)
	}
	return claims, nil
}

// Reach reads the issuer's description and its keys now, past anything kept, and says what is wrong with them.
func (s *Issuers) Reach(ctx context.Context, issuer string) error {
	e, err := s.entry(ctx, issuer, true)
	if err != nil {
		return err
	}
	set, err := e.keys.refresh(ctx)
	if err != nil {
		return unreadableKeys(err)
	}
	for i := range set.Len() {
		if key, ok := set.Key(i); ok && signsTokens(key) {
			return nil
		}
	}
	return fmt.Errorf("%w: it publishes no key of a kind that is taken", ErrUnreachable)
}

// signsTokens says whether a key can be the one of a signature in oidcAllowedAlgs.
func signsTokens(key jwk.Key) bool {
	if key.KeyUsage() == string(jwk.ForEncryption) {
		return false
	}
	if alg := key.Algorithm().String(); alg != "" {
		return slices.Contains(oidcAllowedAlgs, jwa.SignatureAlgorithm(alg))
	}
	return key.KeyType() == jwa.RSA || key.KeyType() == jwa.EC
}

// entry returns what is known of an issuer, reading it where it is not kept or too old. While one caller reads, others
// who need the same issuer wait for that answer, and nobody else waits at all. With fresh it is always read.
func (s *Issuers) entry(ctx context.Context, issuer string, fresh bool) (*issuerEntry, error) {
	if err := s.cfg.CheckURL(issuer); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnreachable, err)
	}
	if fresh {
		return s.read(ctx, issuer)
	}
	for {
		kept, reading, first := s.look(issuer)
		if kept != nil {
			return kept, nil
		}
		if first {
			s.readForAll(ctx, issuer, reading)
			return reading.entry, reading.err
		}
		select {
		case <-reading.done:
			if !reading.left {
				return reading.entry, reading.err
			}
		case <-ctx.Done():
			return nil, fmt.Errorf("%w: %w", ErrUnreachable, ctx.Err())
		}
	}
}

// look returns what is kept of an issuer where it is young enough, else the reading that is under way. With first there
// was none: the caller has just begun it and must end it.
func (s *Issuers) look(issuer string) (kept *issuerEntry, reading *issuerReading, first bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.of[issuer]; e != nil && s.cfg.Now().Sub(e.readAt) < s.cfg.DescriptionTTL {
		return e, nil, false
	}
	if under := s.reading[issuer]; under != nil {
		return nil, under, false
	}
	begun := &issuerReading{done: make(chan struct{}), err: ErrUnreachable}
	s.reading[issuer] = begun
	return nil, begun, true
}

// readForAll reads an issuer's description for everybody who waits for it. Where that fails, the one that is kept
// serves on, but not for ever: an issuer that moved, or closed, must not be spoken for by what it once said.
func (s *Issuers) readForAll(ctx context.Context, issuer string, reading *issuerReading) {
	defer func() {
		s.mu.Lock()
		delete(s.reading, issuer)
		s.mu.Unlock()
		close(reading.done)
	}()
	e, err := s.read(ctx, issuer)
	if err != nil {
		if old := s.unreadKept(issuer); old != nil {
			e, err = old, nil
		}
	}
	reading.entry, reading.err, reading.left = e, err, ctx.Err() != nil
}

// unreadKept returns what is kept of an issuer while it may still serve without being read again, or nil.
func (s *Issuers) unreadKept(issuer string) *issuerEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.of[issuer]; e != nil && s.cfg.Now().Sub(e.readAt) < servesUnread {
		return e
	}
	return nil
}

// read asks an issuer for its description, checks it and keeps it.
func (s *Issuers) read(ctx context.Context, issuer string) (*issuerEntry, error) {
	address := strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration"
	doc, err := fetchOIDCDiscovery(ctx, s.cfg.HTTPClient, address)
	if err != nil {
		return nil, err
	}
	if err := checkDescription(issuer, doc, s.cfg.CheckURL); err != nil {
		return nil, err
	}
	return s.keep(issuer, doc), nil
}

// keep puts a description in the place of the one before it, with the keys that were read already where they are still
// at the same address. Over mostIssuers, the issuer read longest ago goes.
func (s *Issuers) keep(issuer string, doc *oidcDiscoveryDocument) *issuerEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := &issuerEntry{doc: doc, readAt: s.cfg.Now()}
	if old := s.of[issuer]; old != nil && old.keys.url == doc.JWKSURI {
		e.keys = old.keys
	} else {
		e.keys = newJWKSCache(doc.JWKSURI, s.cfg.KeysTTL, s.cfg.HTTPClient)
		e.keys.now = s.cfg.Now
	}
	s.of[issuer] = e
	if len(s.of) > mostIssuers {
		oldest := ""
		for name, other := range s.of {
			if name != issuer && (oldest == "" || other.readAt.Before(s.of[oldest].readAt)) {
				oldest = name
			}
		}
		delete(s.of, oldest)
	}
	return e
}

// checkDescription refuses a description that is not the issuer's own, or that leads somewhere it may not. A
// description that names another issuer would let one provider answer for another.
func checkDescription(issuer string, doc *oidcDiscoveryDocument, check func(string) error) error {
	if doc.Issuer != issuer {
		return fmt.Errorf("%w: the description of issuer %q is that of issuer %q", ErrUnreachable, issuer, doc.Issuer)
	}
	for _, needed := range []struct{ name, address string }{
		{"authorization_endpoint", doc.AuthorizationEndpoint},
		{"token_endpoint", doc.TokenEndpoint},
		{"jwks_uri", doc.JWKSURI},
	} {
		if needed.address == "" {
			return fmt.Errorf("%w: the description has no %s", ErrUnreachable, needed.name)
		}
		if err := check(needed.address); err != nil {
			return fmt.Errorf("%w: %s: %w", ErrUnreachable, needed.name, err)
		}
	}
	return nil
}

// verified returns an ID token whose signature is by one of the issuer's keys, and the claims in it as they were sent.
func (s *Issuers) verified(ctx context.Context, e *issuerEntry, raw string) (jwt.Token, []byte, error) {
	payload, _, err := signedPayload(ctx, e.keys, raw, oidcAllowedAlgs...)
	if errors.Is(err, ErrUnreachable) {
		return nil, nil, err
	}
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrIdentityVerification, err)
	}
	tok, err := readClaims(payload)
	return tok, payload, err
}

// checkIDToken checks what every ID token must say, whoever made it: who it is by, for whom, about whom, and when. A
// token whose time is over is ErrExpired, and like every other failure ErrIdentityVerification.
func checkIDToken(tok jwt.Token, issuer, clientID string, now time.Time) error {
	if tok.Issuer() == "" || tok.Issuer() != issuer {
		return fmt.Errorf("%w: the token is another issuer's", ErrIdentityVerification)
	}
	if err := checkAudience(tok, clientID); err != nil {
		return err
	}
	// The party a token was made for is told apart from others who may read it by azp, so it must be there where there
	// are several, and must be right wherever it is.
	if azp, there := tok.Get("azp"); (there || len(tok.Audience()) > 1) && azp != clientID {
		return fmt.Errorf("%w: the token was made for another client", ErrIdentityVerification)
	}
	switch exp := tok.Expiration(); {
	case exp.IsZero():
		return fmt.Errorf("%w: missing exp", ErrIdentityVerification)
	case !now.Before(exp):
		return fmt.Errorf("%w: %w", ErrIdentityVerification, ErrExpired)
	}
	if tok.IssuedAt().IsZero() {
		return fmt.Errorf("%w: missing iat", ErrIdentityVerification)
	}
	if latest := now.Add(clockSkew); tok.IssuedAt().After(latest) || tok.NotBefore().After(latest) {
		return fmt.Errorf("%w: the token is not valid yet", ErrIdentityVerification)
	}
	if tok.Subject() == "" {
		return fmt.Errorf("%w: missing sub", ErrIdentityVerification)
	}
	return nil
}

// tokenNonce is the nonce claim, or empty.
func tokenNonce(tok jwt.Token) string {
	v, _ := tok.Get("nonce")
	n, _ := v.(string)
	return n
}
