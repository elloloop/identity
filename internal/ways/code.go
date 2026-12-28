package ways

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"unicode"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
)

// digits is how long a code is.
const digits = 6

// What a digest is of. The word is part of the digest, so one kind of secret never stands in for another.
const (
	ofCode = "code"
	ofLink = "link"
)

// codeChallenge is what an attempt keeps for a code beside its digest. Address, Domain, KeyVersion and Before are the
// parts of the name that the attempt has no column for: where the project keeps no such address, Address is empty,
// KeyVersion is the key its digest was made with, and Before is its digest under the key from before, while that one
// lives. Link is the digest of the link's secret, where the mail had a link.
type codeChallenge struct {
	Address    string `json:"address,omitempty"`
	Domain     string `json:"domain,omitempty"`
	KeyVersion int32  `json:"key_version,omitempty"`
	Before     string `json:"before,omitempty"`
	Link       []byte `json:"link,omitempty"`
}

// challengeFor is what an attempt keeps of the name its code is for. provedBy reads it back.
func challengeFor(n identity.Name) codeChallenge {
	return codeChallenge{Address: n.Address, Domain: n.Domain, KeyVersion: n.KeyVersion, Before: n.Before}
}

// provedBy is the name that the right code of an attempt proves, with all that was kept of it.
func (c codeChallenge) provedBy(kind string, a identity.ProofAttempt) identity.Name {
	return identity.Name{
		Kind: kind, Value: a.Value, Address: c.Address, Domain: c.Domain, KeyVersion: c.KeyVersion, Before: c.Before,
	}
}

// newCode makes a code of six digits, each as likely as any other. Without randomness there is no code: none is made in
// some other way.
func newCode() (string, error) {
	const codes = 1_000_000 // as many as there are of that length
	n, err := rand.Int(rand.Reader, big.NewInt(codes))
	if err != nil {
		return "", fmt.Errorf("making a code: %w", err)
	}
	return fmt.Sprintf("%0*d", digits, n.Int64()), nil
}

// newSecret makes the secret of a link, a state or a nonce: 32 random bytes in base64url without padding.
func newSecret() (string, error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return "", fmt.Errorf("making a secret: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(secret), nil
}

// readCode takes the six digits out of what somebody typed or pasted: without spaces, hyphens and the marks for
// direction that a paste brings, and with the digits of any script as 0 to 9. It is empty for anything that is no code,
// which then matches nothing, like a wrong one.
func readCode(typed string) string {
	code := make([]rune, 0, digits)
	for _, r := range typed {
		switch {
		case unicode.IsSpace(r), unicode.In(r, unicode.Pd, unicode.Cf):
			continue
		case !unicode.IsDigit(r), len(code) == digits:
			return ""
		}
		code = append(code, digitOf(r))
	}
	if len(code) != digits {
		return ""
	}
	return string(code)
}

// digitOf is a digit of any script as 0 to 9. Unicode keeps the ten digits of a script together and in their order.
func digitOf(digit rune) rune {
	first := digit
	for unicode.IsDigit(first - 1) {
		first--
	}
	return '0' + (digit-first)%10
}

// digest is what is kept of a secret that somebody is to send back. A code has only a million values, so its digest is
// made with the server's key: whoever reads the table cannot try them all. The attempt is part of it, so the digest is
// of no use in another attempt's row, and the word at the front keeps this use of the key apart from others. Each part
// has its length before it, so no two lists of parts read the same.
func (s *Service) digest(what, attemptID, secret string) []byte {
	mac := hmac.New(sha256.New, s.Pepper)
	for _, part := range []string{"proof", what, attemptID, secret} {
		mac.Write([]byte(strconv.Itoa(len(part)) + ":" + part))
	}
	return mac.Sum(nil)
}

// matches says whether a secret is the one a digest was made of, in a time that does not depend on how much of it is
// right. An empty digest and an empty secret match nothing. The digest is made either way, so a proof that was sent
// nothing takes as long as one that was.
func (s *Service) matches(kept []byte, what, attemptID, secret string) bool {
	same := hmac.Equal(s.digest(what, attemptID, secret), kept)
	return same && secret != ""
}

// keep writes what an attempt has to remember of its question.
func keep(challenge any) (json.RawMessage, error) { return json.Marshal(challenge) }

// kept reads it again. An attempt whose question was never sent keeps nothing, and gives the zero value, which no
// answer matches: it is refused like a wrong answer, and does not fail like a fault.
func kept[T any](a identity.ProofAttempt) (T, error) {
	var challenge, none T
	switch string(bytes.TrimSpace(a.Challenge)) {
	case "", "{}", "null":
		return none, nil
	}
	d := json.NewDecoder(bytes.NewReader(a.Challenge))
	d.DisallowUnknownFields()
	if err := d.Decode(&challenge); err != nil {
		// The decoder's own words quote what it read.
		return none, errors.New("what the answer to proof " + a.ID + " must match cannot be read")
	}
	return challenge, nil
}

// sent is what the answer to a code that was sent says. It is made from the question alone and never from whether
// somebody holds the name, and the same function makes it when nothing was sent. SendAgainAtMs is left to whoever
// keeps that clock.
//
// Somebody who typed the name before they are signed in has it on their screen, and reads it as they typed it. A session,
// and a name picked by its id, may be in other hands than the mailbox or the phone, so those see it half hidden.
func sent(st identity.Start, n identity.Name, from string, signedIn bool) identity.CodeSent {
	shown := st.Address
	if signedIn || st.IdentifierID != "" {
		shown = identity.Hidden(n.Kind, n.Address)
	}
	return identity.CodeSent{Shown: shown, Digits: digits, From: from}
}

// codeFields are the values of a code's message that are no secret: how many seconds the code still works, and for a kind
// that names an account the one that asked. Where the session came in by nothing that can be shown there is no account
// among them, and the words say so. The kind stays the same: whoever reads that a code signs them in does not expect it to
// give their address to somebody.
func (s *Service) codeFields(ctx context.Context, a identity.ProofAttempt, kind string) (map[string]string, error) {
	fields := map[string]string{"expires_in": strconv.FormatInt((a.ExpiresAtMs-s.now())/1000, 10)}
	if !slices.Contains(identity.Kinds[kind].Required, "account") {
		return fields, nil
	}
	account, err := s.shownAccount(ctx)
	if err != nil {
		return nil, err
	}
	if account != "" {
		fields["account"] = account
	}
	return fields, nil
}

// sendCode sends a code's message while the caller waits. The error comes back as it is, and the line beside it says which
// attempt it was: nothing of the address or the code.
func (s *Service) sendCode(ctx context.Context, a identity.ProofAttempt, kind string, about identity.Told, secret map[string]string) error {
	if _, err := s.Teller.Now(ctx, kind, about, secret); err != nil {
		observability.LoggerFor(ctx, s.Log).Warn("code_not_sent", zap.String("way", a.Way), zap.String("attempt_id", a.ID))
		return err
	}
	return nil
}
