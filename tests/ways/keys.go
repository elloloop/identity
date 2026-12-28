//go:build e2e || load

package ways

import (
	"bytes"
	"cmp"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"google.golang.org/protobuf/proto"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
)

// Key is anything a person can prove who they are with. A Device starts a proof with it and answers with it, and need
// not know which kind it is.
type Key interface {
	// Way is which of the contract's ways it is.
	Way() pb.Way
	// Start fills in what the app sends to begin: the address typed, the button pressed.
	Start(r *pb.StartProofRequest)
	// Answer fills in what the app sends once the service asked: the code read, the passkey's signature, what the
	// provider's page came back with.
	Answer(w *World, asked *pb.StartProofResponse, r *pb.FinishProofRequest)
}

// code is a code sent to an address or a number its person can read.
type code struct {
	who  *Person
	name string
	// before is how many letters the name had when the proof began, so the answer reads the new one.
	before int

	// mu guards the code that was read, and for which proof: whoever answers that one again types the same.
	mu    sync.Mutex
	proof string
	read  string
}

// Code is the code sent to one of the person's names: a mailed one to an address, a text to a number, which starts with
// a +. Anybody may ask for a code to a name that is not theirs, so whether the person can read it is looked at when they
// answer.
func (p *Person) Code(name string) Key { return &code{who: p, name: name} }

// Way is a code by mail or by text.
func (c *code) Way() pb.Way {
	if isNumber(c.name) {
		return pb.Way_WAY_PHONE_CODE
	}
	return pb.Way_WAY_EMAIL_CODE
}

// isNumber tells a phone's number from an address.
func isNumber(name string) bool { return strings.HasPrefix(name, "+") }

// digitsOf are the digits of a phone number, from its country on. So two spellings of one number are the same.
func digitsOf(number string) string {
	digits := strings.Map(func(r rune) rune {
		if r < '0' || r > '9' {
			return -1
		}
		return r
	}, number)
	return strings.TrimPrefix(digits, "00")
}

// Start asks for a code to the name, and remembers what was there before it. Somebody who types a code they did not
// read has no letters to count.
func (c *code) Start(r *pb.StartProofRequest) {
	r.Way, r.Address = c.Way(), c.name
	if c.who != nil {
		c.before = len(c.letters(c.who.w))
	}
}

// letters are what came to the name so far, oldest first. Services that work by themselves are not kept busy for it.
func (c *code) letters(w *World) []Letter {
	if !w.setup.working {
		w.Settle()
	}
	if isNumber(c.name) {
		return w.Texts.got(c.name)
	}
	return w.Post.got(c.name)
}

// letterTakes is far longer than a letter is on its way from a service that works by itself.
const letterTakes = 30 * time.Second

// awaited are the letters once another came to the name, or what there is where none does. Only services that work by
// themselves are waited for: from the others everything has come.
func (c *code) awaited(w *World) []Letter {
	letters := c.letters(w)
	began := time.Now()
	for pause := time.Millisecond; w.setup.working && len(letters) <= c.before && time.Since(began) < letterTakes; {
		time.Sleep(pause)
		pause = min(2*pause, 50*time.Millisecond)
		letters = c.letters(w)
	}
	return letters
}

// Answer reads the letter that came since the proof began, and types its code. The same proof is answered with the same
// code, whatever came since.
func (c *code) Answer(w *World, asked *pb.StartProofResponse, r *pb.FinishProofRequest) {
	w.T.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.read == "" || c.proof != asked.GetProofId() {
		c.read = c.fromLetter(w, asked)
		c.proof = asked.GetProofId()
	}
	r.Answer = &pb.FinishProofRequest_Code{Code: c.read}
}

// fromLetter reads the code in the one letter that came since the proof began, and checks what the app was told of it:
// where it went, how long it is, and nothing of the code itself.
func (c *code) fromLetter(w *World, asked *pb.StartProofResponse) string {
	w.T.Helper()
	if !slices.ContainsFunc(c.who.Names, func(name string) bool { return strings.EqualFold(name, c.name) }) {
		w.T.Fatalf("a code to %s cannot be read by somebody who reads %v", c.name, c.who.Names)
	}
	sent := asked.GetCodeSent()
	if sent == nil {
		w.T.Fatalf("a code to %s was asked for, and the service answered with %T", c.name, asked.GetAsk())
	}
	letters := c.awaited(w)
	if came := len(letters) - c.before; came != 1 {
		w.T.Fatalf("%d letters came to %s since its code was asked for, and one must", came, c.name)
	}
	read := letters[len(letters)-1].Code(w)

	kind, shown := identity.KindEmail, sent.GetShown()
	same := strings.EqualFold(shown, c.name)
	if isNumber(c.name) {
		// The app is told the number as it was typed.
		kind, same = identity.KindPhone, digitsOf(shown) == digitsOf(c.name)
	}
	if !same && !strings.EqualFold(shown, identity.Hidden(kind, c.name)) {
		w.T.Errorf("the app was told that the code went to %q, and it went to %s", shown, c.name)
	}
	if int(sent.GetDigits()) != len(read) {
		w.T.Errorf("the app was told of a code of %d digits, and it has %d", sent.GetDigits(), len(read))
	}
	if tracesOf(w.T, read).in(strings.ToLower(inWords(asked))) {
		w.T.Errorf("the answer to whoever asked for a code to %s has the code in it", c.name)
	}
	return read
}

// Typed is a code somebody types without having read it, such as a guess or one that was told to them.
type Typed struct {
	Name string
	Code string
}

// Way is a code by mail or by text.
func (k Typed) Way() pb.Way { return (&code{name: k.Name}).Way() }

// Start asks for a code to the name.
func (k Typed) Start(r *pb.StartProofRequest) { (&code{name: k.Name}).Start(r) }

// Answer types the code as it is.
func (k Typed) Answer(_ *World, _ *pb.StartProofResponse, r *pb.FinishProofRequest) {
	r.Answer = &pb.FinishProofRequest_Code{Code: k.Code}
}

// Password is a password typed with a name: an address, or the name a parent or a company made.
type Password struct {
	Name   string
	Secret string
}

// Way is a password.
func (k Password) Way() pb.Way { return pb.Way_WAY_PASSWORD }

// Start names the account by what was typed.
func (k Password) Start(r *pb.StartProofRequest) { r.Way, r.Address = pb.Way_WAY_PASSWORD, k.Name }

// Answer types the password.
func (k Password) Answer(_ *World, _ *pb.StartProofResponse, r *pb.FinishProofRequest) {
	r.Answer = &pb.FinishProofRequest_Password{Password: k.Secret}
}

// Passkey is a passkey made on a device, or synced to all of them. It signs what it is asked to, as an authenticator
// does, and shows that a person unlocked it.
type Passkey struct {
	ID     []byte
	Handle []byte
	// Site is the web address it was made for: it signs for no other.
	Site  string
	key   *ecdsa.PrivateKey
	count atomic.Uint32
	// Locked makes it answer without having checked who holds the device.
	Locked bool
	// Origin is the page that asks, when a journey plays a page that is not the product's.
	Origin string
}

// Way is a passkey.
func (k *Passkey) Way() pb.Way { return pb.Way_WAY_PASSKEY }

// Start asks for the options to sign.
func (k *Passkey) Start(r *pb.StartProofRequest) { r.Way = pb.Way_WAY_PASSKEY }

// page is the page that asks: the product's app on the web, unless a journey plays another.
func (k *Passkey) page() string { return cmp.Or(k.Origin, "https://app."+k.Site) }

// What an authenticator says of a signature, by the bits of WebAuthn's authenticator data.
const (
	passkeyTouched  byte = 1 << 0
	passkeyUnlocked byte = 1 << 2
	passkeyMade     byte = 1 << 6
)

const (
	// passkeyIDLength is how long the id of a new passkey is.
	passkeyIDLength = 32
	// passkeyChallengeLeast is how short a challenge may be and still be another one each time.
	passkeyChallengeLeast = 16
	// passkeyES256 is ECDSA with SHA-256 over P-256, as COSE numbers it.
	passkeyES256 = -7
)

// passkeyBytes are bytes as WebAuthn writes them in JSON.
type passkeyBytes []byte

// MarshalText writes the bytes in base64 for addresses, without padding.
func (b passkeyBytes) MarshalText() ([]byte, error) {
	return base64.RawURLEncoding.AppendEncode(nil, b), nil
}

// UnmarshalText reads what MarshalText writes.
func (b *passkeyBytes) UnmarshalText(text []byte) error {
	read, err := base64.RawURLEncoding.AppendDecode(nil, text)
	if err != nil {
		return err
	}
	*b = read
	return nil
}

// passkeyOptions are what a page hands its browser, to make a passkey or to use one. Both have a challenge.
type passkeyOptions struct {
	Challenge passkeyBytes `json:"challenge"`

	// To make one: for which site and account, of which kind, and whether the person is asked to unlock the device.
	RP struct {
		ID string `json:"id"`
	} `json:"rp"`
	User struct {
		ID passkeyBytes `json:"id"`
	} `json:"user"`
	Kinds     []passkeyKind `json:"pubKeyCredParams"`
	Selection struct {
		UserVerification string `json:"userVerification"`
	} `json:"authenticatorSelection"`

	// To use one: of which site, and which of its keys. None named is any.
	RPID    string `json:"rpId"`
	Allowed []struct {
		ID passkeyBytes `json:"id"`
	} `json:"allowCredentials"`
}

// passkeyKind is one kind of key the site takes.
type passkeyKind struct {
	Type string `json:"type"`
	Alg  int    `json:"alg"`
}

// passkeyOptionsIn reads the options as a browser does. Without a challenge there is nothing to sign.
func passkeyOptionsIn(w *World, options string) passkeyOptions {
	w.T.Helper()
	var read struct {
		PublicKey passkeyOptions `json:"publicKey"`
	}
	if err := json.Unmarshal([]byte(options), &read); err != nil {
		w.T.Fatalf("reading the options of a passkey: %v", err)
	}
	if length := len(read.PublicKey.Challenge); length < passkeyChallengeLeast {
		w.T.Fatalf("the options of a passkey have a challenge of %d bytes, and it takes %d or more", length, passkeyChallengeLeast)
	}
	return read.PublicKey
}

// passkeyClient is what the browser says of the page that asked, which the passkey signs.
type passkeyClient struct {
	Type        string       `json:"type"`
	Challenge   passkeyBytes `json:"challenge"`
	Origin      string       `json:"origin"`
	CrossOrigin bool         `json:"crossOrigin"`
}

// passkeyCredential is what the browser gives the page: a key that was made, or something one signed.
type passkeyCredential struct {
	ID       passkeyBytes    `json:"id"`
	RawID    passkeyBytes    `json:"rawId"`
	Type     string          `json:"type"`
	Response passkeyResponse `json:"response"`
}

type passkeyResponse struct {
	Client passkeyBytes `json:"clientDataJSON"`

	Attestation passkeyBytes `json:"attestationObject,omitempty"`
	Transports  []string     `json:"transports,omitempty"`

	Data      passkeyBytes `json:"authenticatorData,omitempty"`
	Signature passkeyBytes `json:"signature,omitempty"`
	Handle    passkeyBytes `json:"userHandle,omitempty"`
}

// passkeyPublic is the public half of a P-256 key as COSE writes it.
type passkeyPublic struct {
	Type  int    `cbor:"1,keyasint"`
	Alg   int    `cbor:"3,keyasint"`
	Curve int    `cbor:"-1,keyasint"`
	X     []byte `cbor:"-2,keyasint"`
	Y     []byte `cbor:"-3,keyasint"`
}

// passkeyAttestation is a new key as its authenticator hands it over, with nobody vouching for what made it.
type passkeyAttestation struct {
	Format    string         `cbor:"fmt"`
	Statement map[string]any `cbor:"attStmt"`
	Data      []byte         `cbor:"authData"`
}

// passkeyJSON is what a browser gives the page, or signs, as it writes it.
func passkeyJSON(w *World, value any) []byte {
	w.T.Helper()
	written, err := json.Marshal(value)
	if err != nil {
		w.T.Fatalf("writing the answer of a passkey: %v", err)
	}
	return written
}

// passkeyData is what an authenticator says each time: the site, what the person did, and how often the key was used.
func passkeyData(site string, flags byte, count uint32) []byte {
	of := sha256.Sum256([]byte(site))
	return binary.BigEndian.AppendUint32(append(of[:], flags), count)
}

// newPasskey makes a credential for the options BeginPasskeyRegistration gave, and the answer
// CompletePasskeyRegistration takes. Options that would leave the person with a key this package cannot make, or one
// that nobody has to unlock, fail the test.
func newPasskey(w *World, options string) (*Passkey, string) {
	w.T.Helper()
	asked := passkeyOptionsIn(w, options)
	switch {
	case asked.RP.ID == "":
		w.T.Fatal("a passkey is to be made for no site")
	case len(asked.User.ID) == 0:
		w.T.Fatal("a passkey is to be made for no account")
	case !slices.Contains(asked.Kinds, passkeyKind{Type: "public-key", Alg: passkeyES256}):
		w.T.Fatalf("a passkey is to be made without ES256, which every device can: %v", asked.Kinds)
	case asked.Selection.UserVerification != "required" && asked.Selection.UserVerification != "preferred":
		w.T.Fatalf("a passkey is to be made without asking who holds the device: %q", asked.Selection.UserVerification)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		w.T.Fatalf("making the key of a passkey: %v", err)
	}
	k := &Passkey{ID: make([]byte, passkeyIDLength), Handle: asked.User.ID, Site: asked.RP.ID, key: key}
	_, _ = rand.Read(k.ID) // It never fails: crypto/rand ends the process instead.

	attestation, err := cbor.Marshal(passkeyAttestation{Format: "none", Statement: map[string]any{}, Data: k.made(w)})
	if err != nil {
		w.T.Fatalf("writing a new passkey: %v", err)
	}
	client := passkeyJSON(w, passkeyClient{Type: "webauthn.create", Challenge: asked.Challenge, Origin: k.page()})
	return k, string(passkeyJSON(w, passkeyCredential{
		ID: k.ID, RawID: k.ID, Type: "public-key",
		Response: passkeyResponse{Client: client, Attestation: attestation, Transports: []string{"internal", "hybrid"}},
	}))
}

// made is what the authenticator says of a key it just made: its id, and its public half after it.
func (k *Passkey) made(w *World) []byte {
	w.T.Helper()
	point, err := k.key.PublicKey.Bytes()
	if err != nil {
		w.T.Fatalf("reading the public key of a passkey: %v", err)
	}
	// The point is written whole: a 4, and then both halves, which are as long as each other.
	half := (len(point) - 1) / 2
	public, err := cbor.Marshal(passkeyPublic{Type: 2, Alg: passkeyES256, Curve: 1, X: point[1 : 1+half], Y: point[1+half:]})
	if err != nil {
		w.T.Fatalf("writing the public key of a passkey: %v", err)
	}
	return slices.Concat(
		passkeyData(k.Site, passkeyTouched|passkeyUnlocked|passkeyMade, 0),
		make([]byte, 16), // Which make of authenticator this is: none that says so.
		[]byte{0, passkeyIDLength}, k.ID, public,
	)
}

// Answer signs the challenge the service gave. A device shows nothing for another site, nor for a list of keys without
// this one, so a journey that asks for either fails.
func (k *Passkey) Answer(w *World, asked *pb.StartProofResponse, r *pb.FinishProofRequest) {
	w.T.Helper()
	if asked.GetPasskeyOptionsJson() == "" {
		w.T.Fatalf("a passkey was to sign, and the service answered with %T", asked.GetAsk())
	}
	options := passkeyOptionsIn(w, asked.GetPasskeyOptionsJson())
	if options.RPID != k.Site {
		w.T.Fatalf("a passkey of %s is asked for by %q, and signs for its own site alone", k.Site, options.RPID)
	}
	allowed := len(options.Allowed) == 0
	for _, one := range options.Allowed {
		allowed = allowed || bytes.Equal(one.ID, k.ID)
	}
	if !allowed {
		w.T.Fatalf("%d passkeys may sign, and this one is not among them", len(options.Allowed))
	}

	flags := passkeyTouched
	if !k.Locked {
		flags |= passkeyUnlocked
	}
	data := passkeyData(k.Site, flags, k.count.Add(1))
	client := passkeyJSON(w, passkeyClient{Type: "webauthn.get", Challenge: options.Challenge, Origin: k.page()})
	clientHash := sha256.Sum256(client)
	digest := sha256.Sum256(slices.Concat(data, clientHash[:]))
	signature, err := ecdsa.SignASN1(rand.Reader, k.key, digest[:])
	if err != nil {
		w.T.Fatalf("signing with a passkey: %v", err)
	}
	r.Answer = &pb.FinishProofRequest_PasskeyJson{PasskeyJson: string(passkeyJSON(w, passkeyCredential{
		ID: k.ID, RawID: k.ID, Type: "public-key",
		Response: passkeyResponse{Client: client, Data: data, Signature: signature, Handle: k.Handle},
	}))}
}

// Authenticator is an app that shows a new code every 30 seconds, with the recovery codes that came with it.
type Authenticator struct {
	w      *World
	Secret string
	// Label is what the app lists it under: the product's name and the account.
	Label    string
	Recovery []string

	// mu guards the code that was typed last, and the half minute it was shown in.
	mu    sync.Mutex
	typed string
	shown int64
}

// Way is an authenticator.
func (k *Authenticator) Way() pb.Way { return pb.Way_WAY_AUTHENTICATOR }

// Start asks for a code of the app.
func (k *Authenticator) Start(r *pb.StartProofRequest) { r.Way = pb.Way_WAY_AUTHENTICATOR }

// Answer types the code the app shows at the World's time.
func (k *Authenticator) Answer(_ *World, _ *pb.StartProofResponse, r *pb.FinishProofRequest) {
	k.w.T.Helper()
	r.Answer = &pb.FinishProofRequest_Code{Code: k.Now()}
}

// authenticatorSeconds is how long an authenticator shows one code.
const authenticatorSeconds = 30

// Now is the code the app shows at the World's time. The service takes each code once, so when the one of this half
// minute was typed already, the clock moves to the next, as a person waits for it. Same gives the old one.
func (k *Authenticator) Now() string {
	k.w.T.Helper()
	k.mu.Lock()
	defer k.mu.Unlock()
	now := k.w.Clock.Now()
	if k.typed != "" && now.Unix()/authenticatorSeconds <= k.shown {
		next := time.Unix((k.shown+1)*authenticatorSeconds, 0)
		k.w.Clock.Pass(next.Sub(now))
		now = next
	}
	shown, err := authenticatorCode(k.Secret, now)
	if err != nil {
		k.w.T.Fatalf("reading the code of an authenticator: %v", err)
	}
	k.w.secret("a code of an authenticator", shown)
	k.typed, k.shown = shown, now.Unix()/authenticatorSeconds
	return shown
}

// authenticatorCode is the code of RFC 6238 for a secret at one time: SHA-1, six digits, 30 seconds.
func authenticatorCode(secret string, at time.Time) (string, error) {
	return totp.GenerateCodeCustom(secret, at, totp.ValidateOpts{
		Period: authenticatorSeconds, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
}

// Same is the code that was typed last, for somebody who types it again.
func (k *Authenticator) Same() string {
	k.w.T.Helper()
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.typed == "" {
		k.w.T.Fatal("no code of this authenticator was typed yet")
	}
	return k.typed
}

// RecoveryCode is one of the codes that came with an authenticator.
type RecoveryCode string

// Way is a recovery code.
func (k RecoveryCode) Way() pb.Way { return pb.Way_WAY_RECOVERY_CODE }

// Start says that a recovery code follows.
func (k RecoveryCode) Start(r *pb.StartProofRequest) { r.Way = pb.Way_WAY_RECOVERY_CODE }

// Answer types the code.
func (k RecoveryCode) Answer(_ *World, _ *pb.StartProofResponse, r *pb.FinishProofRequest) {
	r.Answer = &pb.FinishProofRequest_Code{Code: string(k)}
}

// Again is a key that gives the very answer it gave before: a double click, a retry of a call that was cut off, or
// somebody who caught the answer on its way.
type Again struct {
	Key

	// mu guards the answer, as a double click comes on two goroutines.
	mu     sync.Mutex
	answer *pb.FinishProofRequest
}

// Answer sends what the key answered the first time, whatever is asked now.
func (k *Again) Answer(w *World, asked *pb.StartProofResponse, r *pb.FinishProofRequest) {
	w.T.Helper()
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.answer == nil {
		first := &pb.FinishProofRequest{}
		k.Key.Answer(w, asked, first)
		k.answer = first
	}
	r.Answer = proto.CloneOf(k.answer).Answer
}
