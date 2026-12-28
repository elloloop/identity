//go:build e2e || load

package ways

import (
	"cmp"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"hash/fnv"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"

	"github.com/elloloop/identity/pkg/oauth"
)

// The providers that do something their own way. Google does everything as the standard has it.
const (
	providerApple     = "apple"
	providerMicrosoft = "microsoft"
	providerGitHub    = "github"
	providerX         = "x"
)

// describedPath is where a server that follows OpenID Connect describes itself.
const describedPath = "/.well-known/openid-configuration"

const (
	// tokenLasts is how long a token of a provider's is good.
	tokenLasts = time.Hour
	// privateAccounts is the directory Microsoft has the accounts in that are of no organisation.
	privateAccounts = "9188040d-6c67-4c5b-b112-36a304b66dad"
	// The team and the key a product has at Apple. The secret it shows there is a token signed with that key.
	appleTeam  = "TEAM555010"
	appleKeyID = "KEY5550199"
)

// openid is a server that signs people in by OpenID Connect, or for GitHub and X by OAuth alone. It is as strict with
// who calls it as the real ones are: about the client's secret, the address people are sent back to, the verifier, and
// that a code serves once.
type openid struct {
	*loginPage
	// name is the provider it is, and empty for a company's own server.
	name string
	// client is who may call, and what they prove it with. returns says whether people may be sent back to an address.
	// Both are asked at every call, so a journey changes them by changing what they read.
	client  func() (id, secret string)
	returns func(address string) bool
	// signs is the key it signs with, and the only one it publishes.
	signs signingKey
	// codes are those given out and not brought yet, and tokens what a code was swapped for.
	codes  map[string]grant
	tokens map[string]grant
	// named are the accounts of which Apple gave the name already.
	named map[string]bool
}

// grant is what a code stands for: the address of the page it was given out at, and who was signed in there.
type grant struct {
	page    url.Values
	account Account
}

// signingKey is a key a server signs with, and the id it publishes it by.
type signingKey struct {
	id  string
	key *rsa.PrivateKey
}

// rsaBits is how long the keys of the servers outside are: the shortest the service takes.
const rsaBits = 2048

func newSigningKey(t testing.TB) signingKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, rsaBits)
	if err != nil {
		t.Fatalf("making a key for a server outside: %v", err)
	}
	return signingKey{id: rand.Text(), key: key}
}

// newOpenID is a server that nobody can reach until it opens.
func newOpenID(w *World, name string, client func() (id, secret string), returns func(address string) bool) *openid {
	w.T.Helper()
	return &openid{
		loginPage: newLoginPage(w), name: name, client: client, returns: returns, signs: newSigningKey(w.T),
		codes: map[string]grant{}, tokens: map[string]grant{}, named: map[string]bool{},
	}
}

// calls are what the server answers.
func (o *openid) calls() http.Handler {
	calls := http.NewServeMux()
	calls.HandleFunc("GET "+authorizePath, o.page)
	calls.HandleFunc("POST "+tokenPath, o.redeems)
	if o.signsTokens() {
		calls.HandleFunc("GET "+describedPath, o.describes)
		calls.HandleFunc("GET "+keysPath, o.publishes)
		return calls
	}
	calls.HandleFunc("GET "+userPath, o.tellsWho)
	if o.name == providerGitHub {
		calls.HandleFunc("GET "+userMailPath, o.tellsAddresses)
	}
	return calls
}

// signsTokens says whether a code is swapped for a signed token that says who somebody is. GitHub and X have none, and
// let the account be read.
func (o *openid) signsTokens() bool { return o.name != providerGitHub && o.name != providerX }

// describes answers with where everything is.
func (o *openid) describes(w http.ResponseWriter, _ *http.Request) {
	at := o.server.URL
	o.answers(w, http.StatusOK, map[string]any{
		"issuer": at, "authorization_endpoint": at + authorizePath, "token_endpoint": at + tokenPath, "jwks_uri": at + keysPath,
		"response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"},
		"id_token_signing_alg_values_supported": []string{jwa.RS256.String()},
		"code_challenge_methods_supported":      []string{"S256"},
	})
}

// publishes answers with the key it signs with.
func (o *openid) publishes(w http.ResponseWriter, _ *http.Request) {
	signs := o.signing()
	keys, err := keySet(signs.id, jwa.RS256, signs.key.Public())
	if err != nil {
		o.fails(w, err)
		return
	}
	o.answers(w, http.StatusOK, keys)
}

// signing is the key it signs with now.
func (o *openid) signing() signingKey {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.signs
}

// rotates makes it sign with another key and publish that one alone.
func (o *openid) rotates() {
	o.w.T.Helper()
	next := newSigningKey(o.w.T)
	o.mu.Lock()
	defer o.mu.Unlock()
	o.signs = next
}

// keySet is a set of one public key.
func keySet(id string, signs jwa.SignatureAlgorithm, public any) (jwk.Set, error) {
	key, err := jwk.FromRaw(public)
	if err != nil {
		return nil, fmt.Errorf("reading a public key: %w", err)
	}
	set := jwk.NewSet()
	if err := errors.Join(
		key.Set(jwk.KeyIDKey, id), key.Set(jwk.AlgorithmKey, signs), key.Set(jwk.KeyUsageKey, jwk.ForSignature), set.AddKey(key),
	); err != nil {
		return nil, fmt.Errorf("making a set of keys: %w", err)
	}
	return set, nil
}

// token is a token with these claims.
func (k signingKey) token(claims map[string]any) (string, error) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("writing the claims of a token: %w", err)
	}
	key, err := jwk.FromRaw(k.key)
	if err != nil {
		return "", errors.New("the key of a server outside cannot be read")
	}
	if err := key.Set(jwk.KeyIDKey, k.id); err != nil {
		return "", fmt.Errorf("naming a key: %w", err)
	}
	signed, err := jws.Sign(payload, jws.WithKey(jwa.RS256, key))
	if err != nil {
		return "", fmt.Errorf("signing a token: %w", err)
	}
	return string(signed), nil
}

// page lets in whoever is signed in here, and sends the browser back with a code. What the real ones show a page of
// their own for, and send nobody back, is refused here with what is wrong.
func (o *openid) page(w http.ResponseWriter, r *http.Request) {
	asked := r.URL.Query()
	if wrong := o.wrongPage(asked); wrong != "" {
		http.Error(w, wrong, http.StatusBadRequest)
		return
	}
	account, there := o.signedIn(r)
	if !there {
		http.Error(w, "nobody is signed in here", http.StatusForbidden)
		return
	}
	code := rand.Text()
	o.w.secret("the state of a page of "+o.server.Name, asked.Get("state"))
	o.w.secret("a code of "+o.server.Name, code)
	o.mu.Lock()
	o.codes[code] = grant{page: asked, account: account}
	o.mu.Unlock()

	back, sent := asked.Get("redirect_uri"), url.Values{"code": {code}, "state": {asked.Get("state")}}
	if o.name == providerApple {
		if err := o.posts(w, back, sent, account); err != nil {
			o.fails(w, err)
		}
		return
	}
	if o.name == "" {
		sent.Set("iss", o.server.URL)
	}
	http.Redirect(w, r, back+"?"+sent.Encode(), http.StatusFound)
}

// posts sends the browser back as Apple does. The first time somebody uses a client their name goes with it, and never
// again.
func (o *openid) posts(w http.ResponseWriter, back string, sent url.Values, a Account) error {
	o.mu.Lock()
	first := !o.named[a.Subject]
	o.named[a.Subject] = true
	o.mu.Unlock()
	if first {
		user, err := json.Marshal(map[string]any{
			"name": map[string]string{"firstName": a.firstName(), "lastName": lastName}, "email": a.Address,
		})
		if err != nil {
			return fmt.Errorf("writing somebody's name: %w", err)
		}
		sent.Set("user", string(user))
	}
	return sendOn(w, back, sent)
}

// wrongPage says what is wrong with the address of a page somebody was sent to, or nothing.
func (o *openid) wrongPage(asked url.Values) string {
	id, _ := o.client()
	switch {
	case asked.Get("client_id") != id:
		return "the page is for another client"
	case o.name != providerGitHub && asked.Get("response_type") != "code":
		return "the page asks for no code"
	case !o.returns(asked.Get("redirect_uri")):
		return "the page sends people back to an address its client has not named"
	case asked.Get("state") == "":
		return "the page has no state"
	case asked.Get("code_challenge") == "" || asked.Get("code_challenge_method") != "S256":
		return "the page has no challenge for a verifier"
	case o.name == "" && asked.Get("nonce") == "":
		return "the page has no nonce"
	default:
		return o.wrongScopes(strings.Fields(asked.Get("scope")), asked.Get("response_mode"))
	}
}

// wrongScopes says what is wrong with what a page asks to be told of somebody, or nothing.
func (o *openid) wrongScopes(scopes []string, mode string) string {
	needed := "openid"
	switch o.name {
	case providerApple:
		if len(scopes) > 0 && mode != "form_post" {
			return "the page asks for a name or an address, which are only posted"
		}
		return ""
	case providerGitHub:
		needed = "read:user"
	case providerX:
		needed = "users.read"
	}
	if !slices.Contains(scopes, needed) {
		return "the page does not ask who somebody is"
	}
	return ""
}

// redeems swaps a code for a token.
func (o *openid) redeems(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		o.refuses(w, "invalid_request")
		return
	}
	id, known := o.knows(r)
	if !known {
		o.refuses(w, "invalid_client")
		return
	}
	if o.name != providerGitHub && r.PostForm.Get("grant_type") != "authorization_code" {
		o.refuses(w, "unsupported_grant_type")
		return
	}
	given, there := o.takes(r.PostForm.Get("code"))
	if !there || r.PostForm.Get("redirect_uri") != given.page.Get("redirect_uri") ||
		oauth.CodeChallengeS256(r.PostForm.Get("code_verifier")) != given.page.Get("code_challenge") {
		o.refuses(w, "invalid_grant")
		return
	}
	o.gives(w, id, given)
}

// takes is what a code stands for. From then on it stands for nothing.
func (o *openid) takes(code string) (grant, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	given, there := o.codes[code]
	delete(o.codes, code)
	return given, there
}

// gives answers a code with what its grant opens.
func (o *openid) gives(w http.ResponseWriter, clientID string, given grant) {
	access := rand.Text()
	o.w.secret("an access token of "+o.server.Name, access)
	o.mu.Lock()
	o.tokens[access] = given
	o.mu.Unlock()
	answer := map[string]any{"access_token": access, "token_type": "bearer"}
	if o.signsTokens() {
		signed, err := o.signing().token(o.says(given, clientID))
		if err != nil {
			o.fails(w, err)
			return
		}
		o.w.secret("a token of "+o.server.Name, signed)
		answer["id_token"], answer["expires_in"] = signed, int(tokenLasts.Seconds())
	}
	o.answers(w, http.StatusOK, answer)
}

// says is what a token says of the account it is given for, and over it the claims of the journey.
func (o *openid) says(given grant, clientID string) map[string]any {
	a, now := given.account, o.w.Clock.Now()
	said := map[string]any{
		"iss": o.server.URL, "aud": clientID, "sub": a.Subject, "name": a.name(),
		"iat": now.Unix(), "exp": now.Add(tokenLasts).Unix(),
	}
	if nonce := given.page.Get("nonce"); nonce != "" {
		said["nonce"] = nonce
	}
	if a.Address != "" {
		said["email"], said["email_verified"] = a.Address, a.Verified
	}
	if a.Strong {
		said["amr"] = []string{"pwd", "otp", "mfa"}
	}
	switch o.name {
	case providerApple:
		delete(said, "name") // It is posted beside the code, once.
	case providerMicrosoft:
		directory, other := a.Claims["tid"].(string)
		if !other {
			directory = privateAccounts
		}
		said["iss"], said["tid"], said["oid"] = o.server.URL+"/"+directory+"/v2.0", directory, a.Subject
		delete(said, "email_verified")
		said["xms_edov"] = a.Verified // Its word for an address whose domain the directory proved.
	}
	a.addsTo(said)
	return said
}

// addsTo puts the claims of an account over what a server says. One that is nil takes away what it says.
func (a *Account) addsTo(said map[string]any) {
	maps.Copy(said, a.Claims)
	maps.DeleteFunc(said, func(_ string, value any) bool { return value == nil })
}

// refuses answers a token call with an error in the provider's words. GitHub has words of its own, and says them as if
// all were well.
func (o *openid) refuses(w http.ResponseWriter, why string) {
	status := http.StatusBadRequest
	if why == "invalid_client" {
		status = http.StatusUnauthorized
	}
	if o.name == providerGitHub {
		status = http.StatusOK
		why = cmp.Or(map[string]string{
			"invalid_client": "incorrect_client_credentials", "invalid_grant": "bad_verification_code",
		}[why], why)
	}
	o.answers(w, status, map[string]string{"error": why})
}

// knows says which client calls, and whether it proved it: with its secret in the form, for X in the header, and for
// Apple by a token it signed.
func (o *openid) knows(r *http.Request) (id string, known bool) {
	wanted, secret := o.client()
	id, shown := r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	if o.name == providerX {
		id, shown = inHeader(r)
	}
	if id != wanted {
		return id, false
	}
	if o.name == providerApple {
		return id, o.signedBy(id, shown, secret) == nil
	}
	return id, subtle.ConstantTimeCompare([]byte(shown), []byte(secret)) == 1
}

// inHeader is the client and the secret in a call's header, where both are escaped as in a form first.
func inHeader(r *http.Request) (id, secret string) {
	user, password, _ := r.BasicAuth()
	id, badID := url.QueryUnescape(user)
	secret, badSecret := url.QueryUnescape(password)
	if badID != nil || badSecret != nil {
		return "", ""
	}
	return id, secret
}

// signedBy says why a token is not one that a client signed for Apple with this private key, or nothing.
func (o *openid) signedBy(clientID, token, private string) error {
	public, err := publicOf(private)
	if err != nil {
		return err
	}
	keys, err := keySet(appleKeyID, jwa.ES256, public)
	if err != nil {
		return err
	}
	_, err = jwt.Parse([]byte(token), jwt.WithKeySet(keys), jwt.WithClock(jwt.ClockFunc(o.w.Clock.Now)),
		jwt.WithIssuer(appleTeam), jwt.WithSubject(clientID), jwt.WithAudience(o.server.URL))
	if err != nil {
		return errors.New("the token that stands for the client's secret does not hold")
	}
	return nil
}

// publicOf is the public half of a private key as Apple hands one out.
func publicOf(private string) (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(private))
	if block == nil {
		return nil, errors.New("this is no key")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("this key cannot be read")
	}
	pair, is := key.(*ecdsa.PrivateKey)
	if !is {
		return nil, errors.New("this key is of another kind")
	}
	return &pair.PublicKey, nil
}

// readBy is the grant whose access token a call shows.
func (o *openid) readBy(w http.ResponseWriter, r *http.Request) (grant, bool) {
	_, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	o.mu.Lock()
	given, there := o.tokens[token]
	o.mu.Unlock()
	if !there {
		o.answers(w, http.StatusUnauthorized, map[string]string{"message": "the token is not known"})
	}
	return given, there
}

// tellsWho answers who the account of an access token is, and over it the claims of the journey. X shows a confirmed
// address where the page asked for it, and nobody's that is not confirmed.
func (o *openid) tellsWho(w http.ResponseWriter, r *http.Request) {
	given, there := o.readBy(w, r)
	if !there {
		return
	}
	a := given.account
	if o.name == providerGitHub {
		said := map[string]any{"id": a.number(), "login": strings.ToLower(a.firstName()), "name": a.name()}
		a.addsTo(said)
		o.answers(w, http.StatusOK, said)
		return
	}
	said := map[string]any{"id": strconv.FormatInt(a.number(), 10), "username": strings.ToLower(a.firstName()), "name": a.name()}
	mayRead := slices.Contains(strings.Fields(given.page.Get("scope")), "users.email")
	asks := slices.Contains(strings.Split(r.URL.Query().Get("user.fields"), ","), "confirmed_email")
	if mayRead && asks && a.Verified && a.Address != "" {
		said["confirmed_email"] = a.Address
	}
	a.addsTo(said)
	o.answers(w, http.StatusOK, map[string]any{"data": said})
}

// tellsAddresses answers which addresses an account at GitHub has, and whether each was checked.
func (o *openid) tellsAddresses(w http.ResponseWriter, r *http.Request) {
	given, there := o.readBy(w, r)
	if !there {
		return
	}
	type address struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	all := []address{}
	if a := given.account; a.Address != "" {
		all = append(all, address{Email: a.Address, Primary: true, Verified: a.Verified})
	}
	o.answers(w, http.StatusOK, all)
}

// lastName is what everybody at the servers outside is called.
const lastName = "Example"

// firstName is what the server calls the person: the first part of their address, or of the server's own name for them
// where they have none.
func (a *Account) firstName() string {
	first, _, _ := strings.Cut(cmp.Or(a.Address, a.Subject), "@")
	first = first[strings.LastIndex(first, "-")+1:]
	if first == "" {
		return "Somebody"
	}
	return strings.ToUpper(first[:1]) + first[1:]
}

func (a *Account) name() string { return a.firstName() + " " + lastName }

// number is the server's number for an account, where it gives numbers: the same one each time, and never 0.
func (a *Account) number() int64 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(a.Subject)) // It takes everything.
	return int64(h.Sum32()) + 1
}
