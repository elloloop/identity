package grant

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/grant/document"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
)

// Why a program did not show who it is, for the log, beside those there is no program for. The program itself learns
// none of them.
const (
	whyTwoIDs       = "client_id_and_assertion_differ"
	whyNothingAsked = "proof_from_a_public_program"
	whyNoProof      = "proof_missing"
	whyOtherProof   = "proof_of_another_kind"
	whySecretWrong  = "secret_wrong"
	whyWordWrong    = "assertion_wrong"
	whyWordUsed     = "assertion_used"
	whyNoKeys       = "keys_unreadable"
)

// noSecret is compared with where an app keeps no digest of a secret, so that the answer takes as long. No secret has it.
var noSecret = strings.Repeat("0", hex.EncodedLen(sha256.Size))

// calling returns the program that calls an address of the token kind, once it showed who it is in the one way it has.
// Whatever is wrong is ProgramProofWrong, and the log alone says what: a caller learns not even whether there is such a
// program.
//
// A public one has nothing to show here. What it trades proves it instead: the verifier of its challenge, or a token that
// nobody else was given.
//
// Wrong ones are counted, and the right one is taken however many wrong ones there were, so nobody shuts a program out.
func (s *Service) calling(ctx context.Context, c Credentials) (*known, error) {
	clientID := claimed(c)
	p, err := s.showsWho(ctx, clientID, c)
	if err == nil {
		return p, nil
	}
	refused, ok := errors.AsType[*identity.Refusal](err)
	if !ok || refused.Reason != refusal.ProgramProofWrong {
		return nil, err
	}
	if !canBeID(clientID) {
		clientID = "" // It is counted with all others that name no program.
	}
	if !s.d.Asked.Allow(limitKey(ctx, "wrong", clientID, networkKey(c.Network)), time.UnixMilli(s.now())) {
		return nil, identity.Refuse(connect.CodeResourceExhausted, refusal.ProgramsAskTooOften,
			"There were too many wrong tries. Wait a minute, then try again.")
	}
	line := []zap.Field{refusal.ProjectID(identity.ProjectOf(ctx).ID), zap.String("why", refused.Whom.Why)}
	if refused.Whom.Why != whyNoProgram { // What names no program may be a secret that was sent in its place.
		line = append(line, zap.String("client_id", clientID))
	}
	observability.LoggerFor(ctx, s.d.Log).Warn("program_proof_wrong", line...)
	return nil, err
}

// showsWho checks what a program sent against the one way it has to show who it is.
func (s *Service) showsWho(ctx context.Context, clientID string, c Credentials) (*known, error) {
	p, why, err := s.programOrWhy(ctx, clientID)
	if err != nil {
		return nil, err
	}
	if clientID == "" { // That of a token made by hand, which is no program that calls.
		p, why = nil, whyNoProgram
	}
	if p == nil {
		rightSecret(known{}, c.Secret) // It takes as long as a wrong secret.
		return nil, wrongProof(why)
	}
	if signer := issuerOf(c.Assertion); signer != "" && signer != clientID {
		return nil, wrongProof(whyTwoIDs)
	}
	switch p.AuthMethod {
	case AuthNone:
		if c.Secret != "" || c.Assertion != "" {
			return nil, wrongProof(whyNothingAsked)
		}
		return p, nil
	case AuthSecret:
		switch {
		case c.Assertion != "":
			return nil, wrongProof(whyOtherProof)
		case c.Secret == "":
			return nil, wrongProof(whyNoProof)
		case !rightSecret(*p, c.Secret):
			return nil, wrongProof(whySecretWrong)
		}
		return p, nil
	case AuthKeys:
		switch {
		case c.Secret != "":
			return nil, wrongProof(whyOtherProof)
		case c.Assertion == "":
			return nil, wrongProof(whyNoProof)
		}
		if err := s.proved(ctx, *p, c.Assertion); err != nil {
			return nil, err
		}
		return p, nil
	default:
		return nil, fmt.Errorf("program %q shows who it is in a way nobody knows: %q", p.ClientID, p.AuthMethod)
	}
}

// wrongProof is the one answer to every program that did not show who it is. why goes to the log alone.
func wrongProof(why string) error {
	return identity.Refuse(connect.CodeUnauthenticated, refusal.ProgramProofWrong,
		"The program did not show who it is.").Of(identity.Whom{Why: why})
}

// claimed is the client id that a program says it has. One that signs may leave it out beside its word (RFC 7521, 4.2),
// and is then who the word says; that is believed only once the word is proved.
func claimed(c Credentials) string {
	if c.ClientID != "" || c.Assertion == "" {
		return c.ClientID
	}
	return issuerOf(c.Assertion)
}

// issuerOf is who a signed word says it is from, before anybody has checked it. It is empty where the word cannot be
// read, or names two (RFC 7523, 3: both are the client).
func issuerOf(word string) string {
	parts := strings.Split(word, ".")
	if len(parts) != 3 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var says struct {
		Issuer  string `json:"iss"`
		Subject string `json:"sub"`
	}
	if err := json.Unmarshal(raw, &says); err != nil || says.Issuer != says.Subject {
		return ""
	}
	return says.Issuer
}

// proved checks the word that a program signed, and that it was not used before (private_key_jwt).
//
// The host of its keys is asked before any transaction. Only a word that is good is written down, so that nobody uses up
// another's.
func (s *Service) proved(ctx context.Context, p known, word string) error {
	issuer, err := s.d.Origins.Of(ctx)
	if err != nil {
		return fmt.Errorf("reading where the project's pages are: %w", err)
	}
	keys, err := s.keysOf(ctx, p)
	if err != nil {
		return err
	}
	id, untilMs, err := document.Proof(word, keys, p.ClientID, []string{issuer, issuer + TokenPath}, s.now())
	if errors.Is(err, document.ErrProof) {
		return wrongProof(whyWordWrong)
	}
	if err != nil {
		return fmt.Errorf("reading the word a program signed: %w", err)
	}
	first, err := s.d.Assertions.Use(ctx, identity.ProgramAssertion{
		ProjectID: identity.ProjectOf(ctx).ID, ClientID: p.ClientID, JTISHA256: digest(id), ExpiresAtMs: untilMs,
	})
	if err != nil {
		return fmt.Errorf("writing down the word a program signed: %w", err)
	}
	if !first {
		return wrongProof(whyWordUsed)
	}
	return nil
}

// keysOf returns the keys a program signs with now: those in its document, or those at the address the document names.
//
// A host that does not answer is no fault of whoever calls, so that is said as it is. One that answers with no keys is
// what a program without any would have.
func (s *Service) keysOf(ctx context.Context, p known) (json.RawMessage, error) {
	if p.KeysURL == "" {
		return p.Keys, nil
	}
	address, err := document.ReadAddress(p.ClientID)
	if err != nil {
		return nil, fmt.Errorf("reading the address of a program with keys: %w", err)
	}
	keys, err := s.d.Documents.Keys(ctx, address, p.KeysURL)
	switch {
	case err == nil:
		return keys, nil
	case ctx.Err() != nil:
		return nil, fmt.Errorf("reading the keys of a program: %w", err)
	case errors.Is(err, document.ErrSilent):
		return nil, identity.Refuse(connect.CodeUnavailable, refusal.ProgramSilent,
			"The address of the program's keys does not answer at the moment. Try again in a few minutes.")
	case errors.Is(err, document.ErrDocument):
		return nil, wrongProof(whyNoKeys)
	default:
		return nil, fmt.Errorf("reading the keys of a program: %w", err)
	}
}

// rightSecret says whether a secret is the one an app keeps. It takes as long for an app that keeps none.
func rightSecret(p known, secret string) bool {
	kept := p.SecretHash
	if kept == "" {
		kept = noSecret
	}
	sum := sha256.Sum256([]byte(secret))
	same := subtle.ConstantTimeCompare([]byte(kept), []byte(hex.EncodeToString(sum[:]))) == 1
	return same && p.SecretHash != "" && secret != ""
}
