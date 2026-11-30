// Command non-human-identity shows a non-human identity's whole life with
// Identity: it generates a key and prints the public half for a human to
// enroll, then signs an assertion with the private half, signs in, renews
// its session and rotates to a new key. The private key never leaves this
// program; only its public half is ever sent.
//
//	non-human-identity keygen -alg eddsa -out key.pem
//	non-human-identity run
//
// run reads its settings from the environment (see loadSettings). It never
// creates an identity or enrolls a key itself: a human with authority over
// the identity does that once, with AddNonHumanIdentityKey.
package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/pkg/jwt"
)

const (
	pemType = "PRIVATE KEY"
	// assertionLifetime is how long each assertion is good for; Identity
	// accepts at most a minute.
	assertionLifetime = time.Minute
	// projectKeyHeader carries the project's publishable key, which tells
	// Identity which project the call is for.
	projectKeyHeader = "X-Project-Key"
	requestTimeout   = 10 * time.Second
	keyFileMode      = 0o600
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: non-human-identity keygen|run")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = keygen(os.Args[2:], os.Stdout)
	case "run":
		err = run(os.Stdout)
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// newKey generates a private key of alg, "eddsa" or "es256".
func newKey(alg string) (crypto.Signer, error) {
	switch alg {
	case "eddsa":
		_, key, err := ed25519.GenerateKey(rand.Reader)
		return key, err
	case "es256":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	return nil, fmt.Errorf("alg must be eddsa or es256, not %q", alg)
}

// describe prints what a human needs to enroll key: its algorithm, its
// public half as base64 of the DER SubjectPublicKeyInfo, and its SHA-256
// fingerprint, which Identity shows beside the key once enrolled.
func describe(w io.Writer, key crypto.Signer) error {
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return err
	}
	alg := identitypb.KeyAlgorithm_KEY_ALGORITHM_ED25519
	if _, ok := key.(*ecdsa.PrivateKey); ok {
		alg = identitypb.KeyAlgorithm_KEY_ALGORITHM_ECDSA_P256
	}
	sum := sha256.Sum256(der)
	_, err = fmt.Fprintf(w, "algorithm:   %s\npublic_key:  %s\nfingerprint: %s\n", alg, base64.StdEncoding.EncodeToString(der), hex.EncodeToString(sum[:]))
	return err
}

func keygen(args []string, w io.Writer) error {
	flags := flag.NewFlagSet("keygen", flag.ContinueOnError)
	alg := flags.String("alg", "eddsa", "eddsa or es256")
	out := flags.String("out", "key.pem", "where to write the private key")
	if err := flags.Parse(args); err != nil {
		return err
	}
	key, err := newKey(*alg)
	if err != nil {
		return err
	}
	if err := writeKey(*out, key); err != nil {
		return err
	}
	return describe(w, key)
}

func writeKey(path string, key crypto.Signer) error {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: der}), keyFileMode)
}

func readKey(path string) (crypto.Signer, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: the key file the operator names, read by its own tool.
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != pemType {
		return nil, fmt.Errorf("%s holds no %s", path, pemType)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("the key cannot sign")
	}
	return signer, nil
}

// settings are what run needs, read from the environment.
type settings struct {
	// url is the base URL of Identity's API, as clients call it.
	url string
	// issuer is Identity's token issuer (GATEWAY_JWT_ISSUER), which an
	// assertion's audience names.
	issuer     string
	project    string
	projectKey string
	identityID string
	keyID      string
	keyFile    string
	// nextKeyFile is where run writes the key it rotates to.
	nextKeyFile string
}

func loadSettings() (settings, error) {
	s := settings{
		url: os.Getenv("DEMO_IDENTITY_URL"), issuer: os.Getenv("DEMO_IDENTITY_ISSUER"),
		project: os.Getenv("DEMO_PROJECT_ID"), projectKey: os.Getenv("DEMO_PROJECT_KEY"),
		identityID: os.Getenv("DEMO_NON_HUMAN_IDENTITY_ID"), keyID: os.Getenv("DEMO_KEY_ID"),
		keyFile: os.Getenv("DEMO_KEY_FILE"), nextKeyFile: os.Getenv("DEMO_NEXT_KEY_FILE"),
	}
	if s.url == "" || s.issuer == "" || s.project == "" || s.identityID == "" || s.keyID == "" || s.keyFile == "" || s.nextKeyFile == "" {
		return s, errors.New("set DEMO_IDENTITY_URL, DEMO_IDENTITY_ISSUER, DEMO_PROJECT_ID, DEMO_NON_HUMAN_IDENTITY_ID, DEMO_KEY_ID, DEMO_KEY_FILE and DEMO_NEXT_KEY_FILE (and DEMO_PROJECT_KEY where the URL does not name the project)")
	}
	return s, nil
}

// identity signs assertions as one non-human identity with one key.
type identity struct {
	s     settings
	key   crypto.Signer
	keyID string
	now   func() time.Time
}

// assertion signs an assertion of typ, which edit may add to.
func (id *identity) assertion(typ string, edit func(*jwt.NonHumanIdentityAssertion)) (string, error) {
	jti, err := jwt.NewNonHumanIdentityJTI()
	if err != nil {
		return "", err
	}
	now := id.now()
	a := &jwt.NonHumanIdentityAssertion{
		Type: typ, KeyID: id.keyID, Issuer: id.s.identityID, Subject: id.s.identityID,
		Audience: jwt.NonHumanIdentityAudience(id.s.issuer, id.s.project),
		IssuedAt: now.Unix(), ExpiresAt: now.Add(assertionLifetime).Unix(), JWTID: jti,
	}
	if edit != nil {
		edit(a)
	}
	return jwt.SignNonHumanIdentityAssertion(a, id.key)
}

func request[T any](s settings, msg *T) *connect.Request[T] {
	req := connect.NewRequest(msg)
	if s.projectKey != "" {
		req.Header().Set(projectKeyHeader, s.projectKey)
	}
	return req
}

func run(w io.Writer) error {
	s, err := loadSettings()
	if err != nil {
		return err
	}
	key, err := readKey(s.keyFile)
	if err != nil {
		return err
	}
	id := &identity{s: s, key: key, keyID: s.keyID, now: time.Now}
	client := identityv1connect.NewIdentityServiceClient(&http.Client{Timeout: requestTimeout}, s.url)
	ctx := context.Background()
	return lifecycle(ctx, client, id, w)
}

// lifecycle signs in, renews the session and rotates to a new key, the
// three things an identity does by itself.
func lifecycle(ctx context.Context, client identityv1connect.IdentityServiceClient, id *identity, w io.Writer) error {
	assertion, err := id.assertion(jwt.NonHumanIdentityAssertionType, nil)
	if err != nil {
		return err
	}
	signedIn, err := client.SignInNonHumanIdentity(ctx, request(id.s, &identitypb.SignInNonHumanIdentityRequest{Assertion: assertion}))
	if err != nil {
		return fmt.Errorf("sign in: %w", err)
	}
	token := signedIn.Msg.GetToken()
	if _, err := fmt.Fprintf(w, "signed in: session %s, access token for %ds, no refresh token\n", token.GetSessionId(), token.GetExpiresIn()); err != nil {
		return err
	}

	assertion, err = id.assertion(jwt.NonHumanIdentityAssertionType, func(a *jwt.NonHumanIdentityAssertion) { a.SessionID = token.GetSessionId() })
	if err != nil {
		return err
	}
	renewed, err := client.RenewNonHumanIdentitySession(ctx, request(id.s, &identitypb.RenewNonHumanIdentitySessionRequest{Assertion: assertion}))
	if err != nil {
		return fmt.Errorf("renew: %w", err)
	}
	if _, err := fmt.Fprintf(w, "renewed: session %s, idle until %s\n", renewed.Msg.GetToken().GetSessionId(), renewed.Msg.GetToken().GetIdleExpiresAt().AsTime().Format(time.RFC3339)); err != nil {
		return err
	}

	next, err := newKey("eddsa")
	if err != nil {
		return err
	}
	nextDER, err := x509.MarshalPKIXPublicKey(next.Public())
	if err != nil {
		return err
	}
	assertion, err = id.assertion(jwt.NonHumanIdentityRotationType, func(a *jwt.NonHumanIdentityAssertion) {
		a.NewKey = &jwt.NonHumanIdentityNewKey{Name: "rotated", Algorithm: jwt.NonHumanIdentityAlgEdDSA, PublicKey: nextDER}
	})
	if err != nil {
		return err
	}
	rotated, err := client.RotateNonHumanIdentityKey(ctx, request(id.s, &identitypb.RotateNonHumanIdentityKeyRequest{Assertion: assertion}))
	if err != nil {
		return fmt.Errorf("rotate: %w", err)
	}
	if err := writeKey(id.s.nextKeyFile, next); err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "rotated: new key %s (fingerprint %s); the old key works until %s\n",
		rotated.Msg.GetKey().GetKeyId(), rotated.Msg.GetKey().GetFingerprint(),
		rotated.Msg.GetPreviousKey().GetExpiresAt().AsTime().Format(time.RFC3339))
	return err
}
