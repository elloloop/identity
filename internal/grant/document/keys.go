package document

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
)

// ErrRedirects and ErrRegistration say what is wrong with a registration.
var (
	ErrRedirects    = errors.New("the redirect addresses are not good")
	ErrRegistration = errors.New("the registration is not good")
)

// ErrProof says that a signed word does not prove who sent it.
var ErrProof = errors.New("the assertion proves nothing")

// KeyAlgorithms are the ones a program may sign its word with. There is none with a shared secret among them.
var KeyAlgorithms = []string{"RS256", "PS256", "ES256", "ES384", "EdDSA"}

// The bounds of keys and of what is signed with them.
const (
	// mostKeys is how many keys a program may have at once: enough to change them, and few enough to try.
	mostKeys = 10
	// An RSA key that is shorter can be broken, and one that is longer keeps this service busy.
	leastRSABits = 2048
	mostRSABits  = 8192
	// mostKeyID is the longest id of a key, and mostProofID the longest of a signed word, in characters.
	mostKeyID   = 256
	mostProofID = 256
	mostProof   = 8 << 10
	// A signed word is good for proofFor at most. clocksDiffer is how far the program's clock may be ahead of this one.
	proofFor     = 5 * time.Minute
	clocksDiffer = time.Minute
)

// secretParts are the fields of a key that nobody but its owner may have (RFC 7518): of RSA and of a curve, and the whole
// of a shared one.
var secretParts = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"}

// ReadKeys reads the public keys of a program (RFC 7517), and returns only what is needed of each: a program that sends a
// private key by mistake has it kept nowhere. Whatever is wrong is ErrDocument, with nothing of a key.
func ReadKeys(raw []byte) (json.RawMessage, error) {
	keys, err := publicKeys(raw)
	if err != nil {
		return nil, noDocument(err)
	}
	return keys, nil
}

// publicKeys is what ReadKeys does, with the rule that was broken alone. A key with no id is taken only where it is the
// only one, as a signed word could not say which it means.
func publicKeys(raw []byte) (json.RawMessage, error) {
	set, err := fieldsOf(raw, mostBytes)
	if err != nil {
		return nil, fmt.Errorf("its keys: %w", err)
	}
	var sent []json.RawMessage
	if json.Unmarshal(set["keys"], &sent) != nil || len(sent) == 0 || len(sent) > mostKeys {
		return nil, fmt.Errorf("its keys are not a list of 1 to %d", mostKeys)
	}
	kept := make([]jwk.Key, 0, len(sent))
	ids := map[string]bool{}
	for i, one := range sent {
		key, err := publicKey(one)
		if err != nil {
			return nil, fmt.Errorf("its key number %d: %w", i+1, err)
		}
		id := key.KeyID()
		if ids[id] || (id == "" && len(sent) > 1) {
			return nil, fmt.Errorf("its key number %d has no kid of its own", i+1)
		}
		ids[id] = true
		kept = append(kept, key)
	}
	public, err := json.Marshal(map[string][]jwk.Key{"keys": kept})
	if err != nil {
		return nil, errors.New("its keys cannot be written down")
	}
	return public, nil
}

// publicKey reads one key, and makes another of its public half with nothing but its id and its algorithm.
//
// The secret parts are looked for in the text itself: a library that knows a field by another kind of key would leave it
// out in silence, and whoever sent it would never learn that it is out in the world.
func publicKey(raw json.RawMessage) (jwk.Key, error) {
	fields, err := fieldsOf(raw, mostBytes)
	if err != nil {
		return nil, err
	}
	for name := range fields {
		if slices.Contains(secretParts, strings.ToLower(name)) {
			return nil, errors.New("it is a private or a shared key, which must not be there, and has to be changed now")
		}
	}
	sent, err := jwk.ParseKey(raw)
	if err != nil {
		return nil, errors.New("it is no key that can be read")
	}
	var public any
	if err := sent.Raw(&public); err != nil {
		return nil, errors.New("it is no key that can be read")
	}
	can, named := algorithmsOf(public), sent.Algorithm().String()
	switch {
	case len(can) == 0:
		return nil, errors.New("it is of none of the kinds RSA of 2048 to 8192 bits, P-256, P-384 and Ed25519")
	case named != "" && !slices.Contains(can, named), sent.KeyUsage() != "" && sent.KeyUsage() != jwk.ForSignature.String():
		return nil, errors.New("it is not for signing in a way that is known here")
	case utf8.RuneCountInString(sent.KeyID()) > mostKeyID || !isShownText(sent.KeyID()):
		return nil, errors.New("its kid is too long, or has a character that no page shows")
	}
	key, err := jwk.FromRaw(public)
	if err != nil {
		return nil, errors.New("it is no key that can be read")
	}
	for field, value := range map[string]string{jwk.KeyIDKey: sent.KeyID(), jwk.AlgorithmKey: named} {
		if value == "" {
			continue
		}
		if err := key.Set(field, value); err != nil {
			return nil, errors.New("its kid or its alg cannot be written down")
		}
	}
	return key, nil
}

// algorithmsOf are the ones a public key can check, and none for a key that is not taken.
func algorithmsOf(public any) []string {
	switch key := public.(type) {
	case *rsa.PublicKey:
		if bits := key.N.BitLen(); bits >= leastRSABits && bits <= mostRSABits && key.E > 1 && key.E%2 == 1 {
			return []string{jwa.RS256.String(), jwa.PS256.String()}
		}
	case *ecdsa.PublicKey:
		if _, err := key.ECDH(); err != nil {
			// It is no point of its curve.
			return nil
		}
		switch key.Curve {
		case elliptic.P256():
			return []string{jwa.ES256.String()}
		case elliptic.P384():
			return []string{jwa.ES384.String()}
		}
	case ed25519.PublicKey:
		if len(key) == ed25519.PublicKeySize {
			return []string{jwa.EdDSA.String()}
		}
	}
	return nil
}

// Proof reads a word that a program signed to prove itself (private_key_jwt, RFC 7523), and returns the id that makes it
// good once, and when it runs out. The caller sees that it is taken once. Whatever is wrong with it is ErrProof.
//
// keys are the program's as ReadKeys gave them. audiences are what it may be made for: the issuer, or the address it was
// sent to.
func Proof(word string, keys json.RawMessage, clientID string, audiences []string, nowMs int64) (jti string, untilMs int64, err error) {
	if len(word) > mostProof || strings.Count(word, ".") != 2 {
		return "", 0, noProof("it is not in three parts, or too long")
	}
	signed, err := signedWith(word, keys)
	if err != nil {
		return "", 0, err
	}
	var says claims
	if pick(signed, mostProof, &says, "iss", "sub", "aud", "jti", "exp", "nbf", "iat") != nil {
		return "", 0, noProof("what is signed is not what the standard says")
	}
	return says.hold(clientID, audiences, nowMs)
}

// claims are what a program says in a word it signs. The times are in seconds.
type claims struct {
	Issuer   string          `json:"iss"`
	Subject  string          `json:"sub"`
	Audience json.RawMessage `json:"aud"`
	ID       string          `json:"jti"`
	Until    *float64        `json:"exp"`
	From     *float64        `json:"nbf"`
	MadeAt   *float64        `json:"iat"`
}

// hold says whether the claims are those of a program that proves itself here and now, and returns the id of the word and
// when it runs out.
//
// The time it runs out is taken as it is, and only that it begins may be a little ahead: a clock that is behind would
// make each word last longer than its program meant.
func (c claims) hold(clientID string, audiences []string, nowMs int64) (string, int64, error) {
	if clientID == "" || c.Issuer != clientID || c.Subject != clientID {
		return "", 0, noProof("iss and sub are not both the client id")
	}
	if audience := c.audience(); audience == "" || !slices.Contains(audiences, audience) {
		return "", 0, noProof("aud is not this service alone")
	}
	if c.Until == nil {
		return "", 0, noProof("it has no exp")
	}
	now, until := float64(nowMs), *c.Until*1000
	if until <= now || until > now+float64(proofFor.Milliseconds()) {
		return "", 0, noProof("exp is past, or more than five minutes ahead")
	}
	for _, begins := range []*float64{c.From, c.MadeAt} {
		if begins != nil && *begins*1000 > now+float64(clocksDiffer.Milliseconds()) {
			return "", 0, noProof("nbf or iat is still to come")
		}
	}
	if c.ID == "" || utf8.RuneCountInString(c.ID) > mostProofID {
		return "", 0, noProof("it has no jti of 1 to 256 characters")
	}
	return c.ID, int64(math.Ceil(until)), nil
}

// audience is whom the word is for, where that is one alone, and empty otherwise. A word for two could be taken from the
// one and shown to the other.
func (c claims) audience() string {
	var one string
	if json.Unmarshal(c.Audience, &one) == nil {
		return one
	}
	var several []string
	if json.Unmarshal(c.Audience, &several) == nil && len(several) == 1 {
		return several[0]
	}
	return ""
}

// signedWith checks the signature of a word with the program's own keys, and returns what was signed. Which key and which
// algorithm is asked of the keys: the word says only which of them it means, and a key or an address in its header is
// never read.
func signedWith(word string, keys json.RawMessage) ([]byte, error) {
	message, err := jws.Parse([]byte(word), jws.WithCompact())
	if err != nil || len(message.Signatures()) != 1 {
		return nil, noProof("it is no signed word")
	}
	header := message.Signatures()[0].ProtectedHeaders()
	if len(header.Critical()) > 0 {
		return nil, noProof("its crit names something that is not known here")
	}
	key, err := keyOf(keys, header.KeyID())
	if err != nil {
		return nil, err
	}
	var public any
	if err := key.Raw(&public); err != nil {
		return nil, fmt.Errorf("reading a key that was kept for a program: %w", err)
	}
	algorithm, only := header.Algorithm(), key.Algorithm().String()
	if !slices.Contains(algorithmsOf(public), algorithm.String()) || (only != "" && only != algorithm.String()) {
		return nil, noProof("its alg is none that its key signs with")
	}
	signed, err := jws.Verify([]byte(word), jws.WithCompact(), jws.WithKey(algorithm, public))
	if err != nil {
		return nil, noProof("its signature is not of the program's key")
	}
	return signed, nil
}

// keyOf is the key that a word names, or the only key where it names none.
func keyOf(keys json.RawMessage, id string) (jwk.Key, error) {
	set, err := jwk.Parse(keys)
	if err != nil {
		return nil, fmt.Errorf("reading the keys that were kept for a program: %w", err)
	}
	for i := range set.Len() {
		key, there := set.Key(i)
		if there && (key.KeyID() == id || (id == "" && set.Len() == 1)) {
			return key, nil
		}
	}
	return nil, noProof("its kid names none of the program's keys")
}

// noProof is ErrProof with the rule that was broken, and nothing of what was sent.
func noProof(why string) error { return fmt.Errorf("%w: %s", ErrProof, why) }
