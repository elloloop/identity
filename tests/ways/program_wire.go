//go:build e2e || load

package ways

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
)

const (
	// programServerPath is where a product says what a program may ask it, before the path of its issuer (RFC 8414).
	programServerPath = "/.well-known/oauth-authorization-server"
	// A program serves its document and its keys here.
	programDocumentPath = "/client.json"
	programKeysPath     = "/keys.json"
	// programByCode is the kind of grant a program with no browser asks for (RFC 8628).
	programByCode = "urn:ietf:params:oauth:grant-type:device_code"
	// programSigned says that a program proves who it is by a word it signed (RFC 7523).
	programSigned = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	// programProofLasts is how long such a word is good.
	programProofLasts = time.Minute
)

// errProgramNoWay is a product that takes no program which makes itself known as this one does.
var errProgramNoWay = errors.New("the product takes no program that makes itself known in this way")

// programRefused is a refusal in the words of RFC 6749. No test compares its sentence.
type programRefused struct {
	Status      int    `json:"-"`
	Word        string `json:"error"`
	Description string `json:"error_description"`
	header      http.Header
}

// String is the refusal as a failure prints it.
func (r *programRefused) String() string {
	return fmt.Sprintf("status %d %s: %s", r.Status, r.Word, r.Description)
}

// programTokens is what a program is given at the token endpoint.
type programTokens struct {
	Access  string `json:"access_token"`
	Kind    string `json:"token_type"`
	Refresh string `json:"refresh_token"`
	Lasts   int    `json:"expires_in"`
	Scope   string `json:"scope"`
}

// lacks says what a program cannot go on without, or "".
func (t programTokens) lacks() string {
	switch {
	case t.Access == "":
		return "no access token"
	case !strings.EqualFold(t.Kind, "Bearer"):
		return "a token of the type " + t.Kind
	case t.Refresh == "":
		return "no refresh token"
	case t.Lasts <= 0:
		return "no word of how long the token lasts"
	case t.Scope == "":
		return "no word of what the token is good for"
	default:
		return ""
	}
}

// programRoad is the way of a program's requests: to the service for the host of a product, and else to the servers
// outside. from is the network it calls from.
type programRoad struct {
	w    *World
	from string
}

// RoundTrip sends one request.
func (o programRoad) RoundTrip(r *http.Request) (*http.Response, error) {
	out := r.Clone(r.Context())
	if slices.ContainsFunc(o.w.hosting().all(), func(p *Product) bool { return p.Host == r.URL.Host }) {
		out.Header.Set("X-Forwarded-For", o.from)
		return o.w.transport(nil).RoundTrip(out)
	}
	out.Header.Set(appNetworkHeader, o.from)
	return o.w.Outside.browser().Transport.RoundTrip(out)
}

// programAnswer is what came back for one request of a program.
type programAnswer struct {
	status int
	header http.Header
	text   []byte
}

// stands is the network the program calls from: its own, or that of the person it is beside. With nobody there it is
// where it last was.
func (g *Program) stands(from *Device) string {
	if g.Network != "" {
		return g.Network
	}
	if from != nil {
		return from.Network
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.near
}

// sends makes one request and follows nothing.
func (g *Program) sends(r *http.Request, from *Device) (programAnswer, error) {
	client := &http.Client{Transport: programRoad{g.w, g.stands(from)}, Timeout: answersWithin, CheckRedirect: staysThere}
	res, err := client.Do(r)
	if err != nil {
		return programAnswer{}, fmt.Errorf("ask %s: %w", r.URL.Host, withoutAddress(err))
	}
	defer func() { _ = res.Body.Close() }()
	text, err := io.ReadAll(io.LimitReader(res.Body, programMostRead))
	if err != nil {
		return programAnswer{}, fmt.Errorf("read the answer of %s: %w", r.URL.Host, err)
	}
	return programAnswer{status: res.StatusCode, header: res.Header, text: text}, nil
}

// opens fetches an address that anybody may read.
func (g *Program) opens(ctx context.Context, address string) (programAnswer, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, address, http.NoBody)
	if err != nil {
		return programAnswer{}, fmt.Errorf("open an address: %w", withoutAddress(err))
	}
	r.Header.Set("Accept", "application/json")
	return g.sends(r, nil)
}

// reads fetches a document that anybody may read.
func (g *Program) reads(ctx context.Context, address string, into any) error {
	said, err := g.opens(ctx, address)
	if err != nil {
		return err
	}
	if said.status != http.StatusOK {
		return fmt.Errorf("a document has the status %d", said.status)
	}
	if err := json.Unmarshal(said.text, into); err != nil {
		return fmt.Errorf("read a document: %w", err)
	}
	return nil
}

// programHint is one of the words a service says beside a 401 or a 403, and empty where it is not there.
func programHint(header http.Header, name string) string {
	_, after, _ := strings.Cut(header.Get("WWW-Authenticate"), name+`="`)
	word, _, _ := strings.Cut(after, `"`)
	return word
}

// known is what the program read of the product it met last.
func (g *Program) known() programKnows {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.knows
}

// id is the program's client id now.
func (g *Program) id() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.ID
}

// knowing is known, for a program that may not have met the service yet.
func (g *Program) knowing(ctx context.Context, s *ProgramService) (programKnows, error) {
	if knows := g.known(); knows.Issuer != "" {
		return knows, nil
	}
	err := g.meets(ctx, s)
	return g.known(), err
}

// meets reads what a service and the product say of themselves, and makes the program known where it is not.
//
// A product that says something wrong of itself fails the test, and one that takes no such program does not.
func (g *Program) meets(ctx context.Context, s *ProgramService) error {
	g.w.T.Helper()
	g.meeting.Lock()
	defer g.meeting.Unlock()
	issuer, err := g.finds(ctx, s.Server.URL)
	if err != nil {
		return err
	}
	var knows programKnows
	if err := g.reads(ctx, programServerOf(issuer), &knows); err != nil {
		return fmt.Errorf("read what the product takes: %w", err)
	}
	if lacks := knows.lacks(issuer); lacks != "" {
		g.w.T.Errorf("%s cannot go on: what the product says of itself has %s", g.Name, lacks)
		return errors.New("the metadata has " + lacks)
	}
	g.mu.Lock()
	g.knows = knows
	g.mu.Unlock()
	return g.makesItselfKnown(ctx, knows)
}

// finds is who signs people in at a service, by what the service itself says to a program that has no token.
func (g *Program) finds(ctx context.Context, service string) (issuer string, err error) {
	sent, err := g.opens(ctx, service+"/")
	if err != nil {
		return "", err
	}
	about := programHint(sent.header, "resource_metadata")
	if sent.status != http.StatusUnauthorized || about == "" {
		return "", fmt.Errorf("the service answers with status %d, and does not say whom to ask", sent.status)
	}
	var says struct {
		Resource string   `json:"resource"`
		Servers  []string `json:"authorization_servers"`
	}
	if err := g.reads(ctx, about, &says); err != nil {
		return "", fmt.Errorf("read what the service is: %w", err)
	}
	if says.Resource != service || len(says.Servers) == 0 {
		return "", errors.New("the document of the service is of another one, or names nobody to ask")
	}
	return says.Servers[0], nil
}

// programServerOf is where an issuer says what it takes. Its own path comes after the well-known one.
func programServerOf(issuer string) string {
	at, err := url.Parse(issuer)
	if err != nil {
		return issuer // Whoever opens it is told that it is no address.
	}
	at.Path = programServerPath + strings.TrimSuffix(at.Path, "/")
	return at.String()
}

// lacks says what is wrong with the metadata for a program that looked it up by an issuer, or "".
func (k programKnows) lacks(issuer string) string {
	switch {
	case k.Issuer != issuer:
		return "another issuer than the one it was looked up by"
	case k.Authorize == "" || k.Token == "":
		return "no address to ask at"
	case !slices.Contains(k.Challenges, "S256"):
		return "no S256"
	case !slices.Contains(k.Methods, "none"):
		return "no way for a program that keeps no secret"
	case !k.SaysIssuer:
		return "no word of who answers in its answers"
	default:
		return ""
	}
}

// makesItselfKnown has the product know the program, in the one way that is this program's.
func (g *Program) makesItselfKnown(ctx context.Context, knows programKnows) error {
	switch g.Kind {
	case ByItsAddress, ByItsAddressWithKeys:
		if !knows.ByAddress || g.Kind == ByItsAddressWithKeys && !slices.Contains(knows.Methods, "private_key_jwt") {
			return errProgramNoWay
		}
		return nil
	default:
	}
	if g.id() == "" {
		if knows.Register == "" {
			return errProgramNoWay
		}
		if refused := g.registers(ctx, nil); refused != nil {
			return fmt.Errorf("register: %s", refused)
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.issuer != knows.Issuer {
		return errors.New("the program's id is from another product, and says nothing here")
	}
	return nil
}

// registers sends what the program says of itself (RFC 7591), and keeps the id it gets.
func (g *Program) registers(ctx context.Context, more map[string]any) *programRefused {
	knows := g.known()
	if knows.Register == "" {
		return &programRefused{Description: "the product names no address to register at"}
	}
	body := map[string]any{"client_name": g.Name, "token_endpoint_auth_method": "none"}
	g.answersTo(body)
	maps.Copy(body, more)
	text, err := json.Marshal(body)
	if err != nil {
		return &programRefused{Description: err.Error()}
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, knows.Register, strings.NewReader(string(text)))
	if err != nil {
		return &programRefused{Description: withoutAddress(err).Error()}
	}
	r.Header.Set("Content-Type", "application/json")
	said, err := g.sends(r, nil)
	if err != nil {
		return &programRefused{Description: err.Error()}
	}
	if said.status != http.StatusCreated {
		return said.refusal()
	}
	var made struct {
		ID string `json:"client_id"`
	}
	if err := json.Unmarshal(said.text, &made); err != nil || made.ID == "" {
		return &programRefused{Status: said.status, Description: "the program was registered and got no id"}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.ID, g.issuer = made.ID, knows.Issuer
	return nil
}

// refusal reads an answer that is none of what was asked for.
func (a programAnswer) refusal() *programRefused {
	refused := &programRefused{Status: a.status, header: a.header}
	if err := json.Unmarshal(a.text, refused); err != nil || refused.Word == "" {
		refused.Description = "an answer that is no refusal in the words of the standard"
	}
	return refused
}

// answersTo writes down where the program takes answers and what it asks with, as its document and its registration both
// say it. One on somebody's computer names its address by the number and by the name, as programs do.
func (g *Program) answersTo(says map[string]any) {
	if g.Back == "" {
		says["grant_types"] = []string{programByCode, "refresh_token"}
		says["response_types"] = []string{}
		return
	}
	backs := []string{g.Back}
	if rest, isNumber := strings.CutPrefix(g.Back, "http://127.0.0.1"); isNumber {
		backs = append(backs, "http://localhost"+rest)
	}
	says["redirect_uris"] = backs
	says["grant_types"] = []string{"authorization_code", "refresh_token"}
	if g.codesToo {
		says["grant_types"] = []string{"authorization_code", programByCode, "refresh_token"}
	}
	says["response_types"] = []string{"code"}
}

// document is what the program serves at its address.
func (g *Program) document() map[string]any {
	says := map[string]any{"client_id": g.ID, "client_name": g.Name, "token_endpoint_auth_method": "none"}
	if g.Kind == ByItsAddressWithKeys {
		says["token_endpoint_auth_method"] = "private_key_jwt"
		says["jwks_uri"] = g.Server.URL + programKeysPath
	}
	g.answersTo(says)
	return says
}

// keys is the public half of what the program signs with.
func (g *Program) keys() map[string]any {
	point := programPoint(g.key)
	half := len(point) / 2
	return map[string]any{"keys": []map[string]string{{
		"kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": programKeyID(g.key),
		"x": base64.RawURLEncoding.EncodeToString(point[:half]), "y": base64.RawURLEncoding.EncodeToString(point[half:]),
	}}}
}

// programPoint is the public half of a key: its two numbers, each of the same length.
func programPoint(key *ecdsa.PrivateKey) []byte {
	public, _ := key.PublicKey.ECDH() // It never fails for a key on P-256, and a program has no other.
	return public.Bytes()[1:]         // The first byte only says that both numbers follow.
}

// programKeyID names a key by itself, so that another key has another name.
func programKeyID(key *ecdsa.PrivateKey) string {
	sum := sha256.Sum256(programPoint(key))
	return hex.EncodeToString(sum[:8])
}

// programSite is the server of a program that is known by its address.
type programSite struct{ g *Program }

// ServeHTTP answers with the program's document and its keys, as they are at this moment.
func (s programSite) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == programDocumentPath:
		programJSON(w, http.StatusOK, s.g.document())
	case r.URL.Path == programKeysPath && s.g.key != nil:
		programJSON(w, http.StatusOK, s.g.keys())
	default:
		http.NotFound(w, r)
	}
}

// posts sends a form to an address of the service as this program, with whatever proves who it is, and reads tokens or
// a refusal. What the form says of the program itself stays as it is.
func (g *Program) posts(ctx context.Context, from *Device, address string, form url.Values) (programTokens, *programRefused) {
	g.w.T.Helper()
	said, refused := g.submits(ctx, from, address, form)
	if refused != nil || len(said.text) == 0 {
		return programTokens{}, refused
	}
	var tokens programTokens
	if err := json.Unmarshal(said.text, &tokens); err != nil {
		g.w.T.Errorf("%s got an answer that it cannot read: %v", g.Name, err)
		return programTokens{}, said.refusal()
	}
	for what, token := range map[string]string{"an access token of ": tokens.Access, "a refresh token of ": tokens.Refresh} {
		if token != "" {
			g.w.secret(what+g.Name, token)
		}
	}
	return tokens, nil
}

// submits is posts for an answer of any kind.
func (g *Program) submits(ctx context.Context, from *Device, address string, form url.Values) (programAnswer, *programRefused) {
	g.w.T.Helper()
	sent := maps.Clone(form)
	header := http.Header{}
	header.Set("Content-Type", "application/x-www-form-urlencoded")
	header.Set("Accept", "application/json")
	if !sent.Has("client_id") && !sent.Has("client_assertion") {
		g.proves(sent, header)
	}
	g.mu.Lock()
	g.posted = append(g.posted, sent)
	g.mu.Unlock()
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, address, strings.NewReader(sent.Encode()))
	if err != nil {
		return programAnswer{}, &programRefused{Description: withoutAddress(err).Error()}
	}
	r.Header = header
	said, err := g.sends(r, from)
	if err != nil {
		return programAnswer{}, &programRefused{Description: err.Error()}
	}
	if said.status != http.StatusOK {
		return programAnswer{}, said.refusal()
	}
	if len(said.text) > 0 && !strings.Contains(said.header.Get("Cache-Control"), "no-store") {
		g.w.T.Errorf("%s got an answer with a token or a code in it that may be stored on its way", g.Name)
	}
	return said, nil
}

// proves adds what says that a form is from this program: its secret, a word that it signs, or its id alone.
func (g *Program) proves(form url.Values, header http.Header) {
	id := g.id()
	switch {
	case g.secret != "":
		word := url.QueryEscape(id) + ":" + url.QueryEscape(g.secret)
		header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(word)))
	case g.key != nil:
		form.Set("client_id", id)
		form.Set("client_assertion_type", programSigned)
		form.Set("client_assertion", g.assertion(nil))
	default:
		form.Set("client_id", id)
	}
}

// assertion is a word the program signs to say who it is. changed sees what it says before that is signed.
func (g *Program) assertion(changed func(claims map[string]any)) string {
	g.w.T.Helper()
	id, now := g.id(), g.w.Clock.Now()
	claims := map[string]any{
		"iss": id, "sub": id, "aud": g.known().Token, "jti": randomHex(16),
		"iat": now.Unix(), "exp": now.Add(programProofLasts).Unix(),
	}
	if changed != nil {
		changed(claims)
	}
	token := gojwt.NewWithClaims(gojwt.SigningMethodES256, gojwt.MapClaims(claims))
	token.Header["kid"] = programKeyID(g.key)
	signed, err := token.SignedString(g.key)
	if err != nil {
		g.w.T.Errorf("%s could not sign who it is: %v", g.Name, err)
	}
	return signed
}

// arrives is where the person's browser comes back to the program, which believes no answer but its own.
func (k *ProgramAsk) arrives(address string) (code string, refused string, err error) {
	at, err := url.Parse(address)
	if err != nil {
		return "", "", errors.New("the browser was sent to a text that is no address")
	}
	says := at.Query()
	at.RawQuery = ""
	switch {
	case at.String() != k.Program.Back:
		return "", "", errors.New("the answer went to another address than the program's")
	case says.Get("state") != k.state:
		return "", "", errors.New("the answer is to another request: its state is not this one's")
	case says.Get("iss") != k.Program.known().Issuer:
		return "", "", errors.New("the answer does not say that it is from the product that was asked")
	case says.Has("code") == says.Has("error"):
		return "", "", errors.New("the answer is neither a yes nor a no")
	}
	if code = says.Get("code"); code != "" {
		k.Program.w.secret("a code for "+k.Program.Name, code)
	}
	return code, says.Get("error"), nil
}

// trades gets the tokens for a code.
func (k *ProgramAsk) trades(ctx context.Context, code string) (*Connected, *programRefused) {
	k.Program.w.T.Helper()
	return k.gets(ctx, url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {k.verifier},
		"redirect_uri": {k.Program.Back}, "resource": {k.Service.Server.URL},
	})
}

// polls asks once whether the person who typed the code has answered.
func (k *ProgramAsk) polls(ctx context.Context) (*Connected, *programRefused) {
	k.Program.w.T.Helper()
	return k.gets(ctx, url.Values{"grant_type": {programByCode}, "device_code": {k.poll}})
}

// gets asks for the first tokens of a yes.
func (k *ProgramAsk) gets(ctx context.Context, form url.Values) (*Connected, *programRefused) {
	g := k.Program
	g.w.T.Helper()
	tokens, refused := g.posts(ctx, k.Device, g.known().Token, form)
	if refused != nil {
		return nil, refused
	}
	if lacks := tokens.lacks(); lacks != "" {
		g.w.T.Errorf("%s was let in, and got %s", g.Name, lacks)
	}
	return &Connected{
		Program: g, Service: k.Service, Device: k.Device, Scopes: strings.Fields(tokens.Scope),
		Lasts: tokens.Lasts, Access: tokens.Access, Refresh: tokens.Refresh,
	}, nil
}
