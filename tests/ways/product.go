//go:build e2e || load

package ways

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwk"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/identityserver"
	identityconnect "github.com/elloloop/identity/internal/connect"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/session"
	"github.com/elloloop/identity/pkg/jwt"
)

// Client is every call of the contract, as one caller makes it.
type Client = identityv1connect.IdentityServiceClient

// Product is one project of the service: a product with an owner, settings, and other services of its own.
type Product struct {
	w    *World
	ID   string
	Name string
	// Host is the address of the product's sign-in, which is how a call says which product it is for.
	Host string
	// Client calls as nobody: an app before anybody signed in.
	Client
	// Owner is who the host appointed. They have a passkey, so a change they make is always recent enough. Their
	// account is at the host's console and not at the product. The host's own projects have none.
	Owner *Device

	// host is whoever runs the service this product is on.
	host *hosting
	// turn is held while the owner signs in, by ownerKey, as they last did at ownerSince.
	turn       sync.Mutex
	ownerKey   *Passkey
	ownerSince time.Time
	// staff counts the staff made here, so each has an address of their own.
	staff atomic.Int64
	// seeing guards seen, which the relay reads while a call is on its way.
	seeing sync.Mutex
	seen   looks
}

// listedAs is the name under which an authenticator lists the accounts of the product. The host's own projects ask for no
// look, so theirs is the one the host set for them.
func (p *Product) listedAs() string {
	p.w.T.Helper()
	if p.ID != staffProject {
		return p.Name
	}
	var cfg identityserver.Config
	for _, change := range p.w.setup.host {
		change(&cfg)
	}
	if cfg.ProjectLookJSON == "" {
		return p.Name
	}
	var look struct {
		AuthenticatorName string `json:"authenticator_name"`
	}
	if err := json.Unmarshal([]byte(cfg.ProjectLookJSON), &look); err != nil {
		p.w.T.Fatalf("the look the host set is no document: %v", err)
	}
	return cmp.Or(look.AuthenticatorName, p.Name)
}

// looks is what a product shows of itself in what it sends.
type looks struct {
	name, sender string
	// linkHost is where its links lead, and textDomain the domain its texts end with, so that a phone fills in the code.
	linkHost, textDomain string
}

// makeProduct makes a product as a host does for a new customer: a project, its address, its owner, and settings the
// owner then writes themselves.
//
// The host's staff write what an owner may not: whose relay carries the product's mail and texts, and which site its
// passkeys are for. The mail all this caused is forgotten, as no journey is about it.
func (w *World) makeProduct(name string, settings ...Setting) *Product {
	w.T.Helper()
	w.Settle() // What waits by now is somebody else's mail, and stays.
	before := w.Post.soFar()
	h := w.hosting()
	staff := h.staffed()
	made := Do(w, staff.AdminCreateProject, &pb.AdminCreateProjectRequest{Name: name, StorageScopeId: strings.ToLower(name)})
	p := h.product(made.GetProjectId(), name)
	h.takes(p)
	h.opens(staff, p)

	p.Owner, p.ownerKey = h.newOwner(p, "owner@"+site(name))
	for _, one := range append(looksLike(p), Setting{"ways.companies", "people"}) {
		p.SetSetting(one.Path, one.Value)
	}
	h.maySend(p.signedInOwner(), p)
	p.SetSettings(settings...)

	w.Settle()
	w.Post.backTo(before)
	return p
}

// Another makes a second product on the same service, which must never see the first one's people.
func (w *World) Another(name string, settings ...Setting) *Product {
	return w.makeProduct(name, settings...)
}

// Staffed is one of the host's own staff, signed in by name with two steps. The first of them was made with the
// server's secret, which passes nothing after that.
func (w *World) Staffed() Client {
	w.T.Helper()
	return w.hosting().staffed()
}

// signedInOwner is the owner, whose sign-in is new enough for every change of theirs.
func (p *Product) signedInOwner() *Device {
	p.w.T.Helper()
	p.turn.Lock()
	defer p.turn.Unlock()
	if now := p.w.Clock.Now(); now.Sub(p.ownerSince) >= provedFor {
		p.Owner.SignIn(p.ownerKey)
		p.ownerSince = now
	}
	return p.Owner
}

// savedSettings are the settings of a product as one read found them.
type savedSettings struct {
	json    string
	version int64
	// byOwner says that the owner read them, and may write what they were read for.
	byOwner bool
}

// staffsWithin are the settings that only the host's staff may change, although the owner has the rest of their section.
var staffsWithin = []string{"accounts.domain", "assurance.android", "assurance.ios"}

// sectionOf is the section a setting is in: ways for ways.companies.
func sectionOf(path string) string {
	section, _, _ := strings.Cut(path, ".")
	return section
}

// saved reads the settings to find or change one of them, or a whole section: as the owner does where it is theirs. The
// others are not shown to them, and the host's staff read those.
func (p *Product) saved(path string) savedSettings {
	p.w.T.Helper()
	section := sectionOf(path)
	staffs := slices.ContainsFunc(staffsWithin, func(kept string) bool { return path == kept || strings.HasPrefix(path, kept+".") })
	if p.Owner != nil && !staffs {
		own := Do(p.w, p.signedInOwner().GetProjectSettings, &pb.GetProjectSettingsRequest{ProjectId: p.ID})
		if slices.Contains(own.GetEditableSections(), section) {
			p.sees(own.GetSettingsJson())
			return savedSettings{json: own.GetSettingsJson(), version: own.GetVersion(), byOwner: true}
		}
	}
	all := Do(p.w, p.host.staffed().GetProjectConfig, &pb.GetProjectConfigRequest{ProjectId: p.ID})
	p.sees(all.GetConfigJson())
	return savedSettings{json: all.GetConfigJson(), version: all.GetVersion()}
}

// change writes values of one section over the settings a read found, under the version it found, as whoever read them.
// It returns why it was refused.
func (p *Product) change(now savedSettings, values ...Setting) *Refusal {
	p.w.T.Helper()
	tree, err := withValues(now.json, values...)
	if err != nil {
		p.w.T.Fatalf("setting %v of %s: %v", values, p.Name, err)
	}
	if !now.byOwner {
		saved, refused := Try(p.w, p.host.staffed().UpsertProjectConfig, &pb.UpsertProjectConfigRequest{
			ProjectId: p.ID, ConfigJson: p.w.asJSON(tree), ExpectedVersion: &now.version,
		})
		if refused == nil {
			p.sees(saved.GetConfigJson())
		}
		return refused
	}
	section := sectionOf(values[0].Path)
	saved, refused := Try(p.w, p.signedInOwner().UpdateProjectSettings, &pb.UpdateProjectSettingsRequest{
		ProjectId: p.ID, SettingsJson: p.w.asJSON(map[string]any{section: tree[section]}), ExpectedVersion: now.version,
	})
	if refused == nil {
		p.sees(saved.GetSettingsJson())
	}
	return refused
}

// SetSetting changes one setting of the product, as its owner does, and leaves the others. One that only the host may
// change is changed by the host's staff.
func (p *Product) SetSetting(path string, value any) {
	p.w.T.Helper()
	p.SetSettings(Setting{path, value})
}

// SetSettings is SetSetting for several, in the order they are given. Those of one section that follow each other are
// saved together, as some are only right with another beside them.
func (p *Product) SetSettings(settings ...Setting) {
	p.w.T.Helper()
	for len(settings) > 0 {
		section := sectionOf(settings[0].Path)
		one := slices.IndexFunc(settings, func(s Setting) bool { return sectionOf(s.Path) != section })
		if one < 0 {
			one = len(settings)
		}
		together := settings[:one]
		if refused := p.change(p.saved(together[0].Path), together...); refused != nil {
			paths := make([]string, len(together))
			for i, setting := range together {
				paths[i] = setting.Path
			}
			p.w.T.Fatalf("setting %s of %s was refused: %v, %s (%s)", strings.Join(paths, ", "), p.Name,
				refused.Code, refused.Says, refused.Reason)
		}
		settings = settings[one:]
	}
}

// RefusedSetting tries a change that must be refused, and returns the refusal. The settings must be as they were.
func (p *Product) RefusedSetting(path string, value any) *Refusal {
	p.w.T.Helper()
	before := p.saved(path)
	refused := p.change(before, Setting{path, value})
	if refused == nil {
		p.w.T.Fatalf("setting %s of %s must be refused, and was accepted", path, p.Name)
	}
	if after := p.saved(path); after != before {
		p.w.T.Errorf("setting %s of %s was refused, and the settings changed: from version %d to %d", path, p.Name, before.version, after.version)
	}
	return refused
}

// Setting reads one value of the settings as they are now, or null for one that was never set.
func (p *Product) Setting(path string) json.RawMessage {
	p.w.T.Helper()
	value, err := valueAt(p.saved(path).json, path)
	if err != nil {
		p.w.T.Fatalf("reading %s of %s: %v", path, p.Name, err)
	}
	return value
}

// withValues is a tree of settings with some of them changed.
func withValues(settings string, values ...Setting) (map[string]any, error) {
	tree, err := treeOf(settings)
	if err != nil {
		return nil, err
	}
	for _, one := range values {
		if err := put(tree, one.Path, one.Value); err != nil {
			return nil, err
		}
	}
	return tree, nil
}

// treeOf reads settings so that one of them can be changed. Numbers stay as they are written.
func treeOf(settings string) (map[string]any, error) {
	var tree map[string]any
	reader := json.NewDecoder(strings.NewReader(settings))
	reader.UseNumber()
	if err := reader.Decode(&tree); err != nil {
		return nil, fmt.Errorf("the settings are no JSON object: %w", err)
	}
	if tree == nil {
		return nil, errors.New("the settings are null")
	}
	return tree, nil
}

// put sets one value in a tree of settings, and makes the sections on its path that are not there yet.
func put(tree map[string]any, path string, value any) error {
	for {
		name, rest, deeper := strings.Cut(path, ".")
		if !deeper {
			tree[name] = value
			return nil
		}
		if tree[name] == nil {
			tree[name] = map[string]any{}
		}
		under, is := tree[name].(map[string]any)
		if !is {
			return fmt.Errorf("%s is one value, and nothing can be under it", name)
		}
		tree, path = under, rest
	}
}

// valueAt is the value at a path of settings, without spaces, or null where nothing was ever set.
func valueAt(settings, path string) (json.RawMessage, error) {
	at := json.RawMessage(settings)
	for name := range strings.SplitSeq(path, ".") {
		var section map[string]json.RawMessage
		if err := json.Unmarshal(at, &section); err != nil {
			return nil, fmt.Errorf("nothing is above %s: %w", name, err)
		}
		next, set := section[name]
		if !set {
			return json.RawMessage("null"), nil
		}
		at = next
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, at); err != nil {
		return nil, fmt.Errorf("the value is no JSON: %w", err)
	}
	return compact.Bytes(), nil
}

// asJSON writes a value a journey gave.
func (w *World) asJSON(value any) string {
	w.T.Helper()
	written, err := json.Marshal(value)
	if err != nil {
		w.T.Fatalf("writing %T as JSON: %v", value, err)
	}
	return string(written)
}

// sees keeps what the settings say the product shows, for whoever reads a letter of it.
func (p *Product) sees(settings string) {
	p.w.T.Helper()
	var all struct {
		Look *struct {
			Name       string `json:"name"`
			Sender     string `json:"sender_address"`
			LinkBase   string `json:"link_base"`
			TextDomain string `json:"text_domain"`
		} `json:"look"`
	}
	if err := json.Unmarshal([]byte(settings), &all); err != nil {
		p.w.T.Fatalf("reading the look of %s: %v", p.Name, err)
	}
	look := all.Look
	if look == nil {
		return // Whoever read them is not shown this section.
	}
	base, err := url.Parse(look.LinkBase)
	if err != nil {
		p.w.T.Fatalf("reading where the links of %s lead: %v", p.Name, err)
	}
	p.seeing.Lock()
	defer p.seeing.Unlock()
	p.seen = looks{name: look.Name, sender: look.Sender, linkHost: base.Host, textDomain: look.TextDomain}
}

// shows is what the product showed of itself when its settings were last read or written here. A World without a
// product shows nothing.
func (p *Product) shows() looks {
	if p == nil {
		return looks{}
	}
	p.seeing.Lock()
	defer p.seeing.Unlock()
	return p.seen
}

// productOf is the product that sent a letter: the one whose address a mail is from, or whose name is in a text. One
// that tells neither is taken for the World's own.
func (w *World) productOf(l Letter) *Product {
	if w.Product == nil || w.Product.host == nil {
		return w.Product
	}
	for _, p := range w.Product.host.all() {
		shown := p.shows()
		if l.HTML == "" && shown.name != "" && strings.Contains(l.Text, shown.name) {
			return p
		}
		if shown.sender != "" && strings.Contains(strings.ToLower(l.From), strings.ToLower(shown.sender)) {
			return p
		}
	}
	return w.Product
}

// Staff is one of the product's own staff, with a passkey, signed in after they got their role. An "admin" is somebody
// of the product with that role in its project. An "owner" is another one like Owner, with an account at the console.
func (p *Product) Staff(role string) *Device {
	p.w.T.Helper()
	address := role + "-" + strconv.FormatInt(p.staff.Add(1), 10) + "@" + site(p.Name)
	if role == identity.RoleOwner {
		owner, key := p.host.newOwner(p, address)
		owner.SignIn(key)
		return owner
	}
	return p.StaffAt(role, address)
}

// StaffAt is Staff for somebody who signs in with this address: a product may take only some for one's own.
func (p *Product) StaffAt(role, address string) *Device {
	p.w.T.Helper()
	who := p.Person(address)
	d := who.SignUp()
	key := d.MakePasskey("Laptop")
	Do(p.w, p.signedInOwner().SetProjectUserRole, &pb.SetProjectUserRoleRequest{ProjectId: p.ID, UserId: who.ID, Role: role})
	d.SignIn(key)
	return d
}

// credentialHeaders is the header each kind of credential is sent in.
var credentialHeaders = map[string]string{
	"publishable":              middleware.ProjectKeyHeader,
	"secret":                   middleware.ProjectKeyHeader,
	"directory_reader":         identityconnect.DirectoryKeyHeader,
	"project_directory_reader": identityconnect.DirectoryKeyHeader,
	"tenant_operator":          middleware.TenantOperatorKeyHeader,
	"account_classifier":       identityconnect.AccountClassifierKeyHeader,
	"managed_child_reader":     identityconnect.ManagedChildKeyHeader,
	"delivery_reporter":        identityconnect.DeliveryReporterKeyHeader,
	"mail_host":                identityconnect.MailHostKeyHeader,
}

// resourceServer is the kind of a service that checks app passwords. It is registered by what it is, and calls with an
// id and a secret of its own.
const resourceServer = "resource_server"

// Service is another service of the product's, which calls with a credential and has no account. kind is one of the
// kinds AdminCreateProjectCredential makes, or "resource_server". Each call makes a new credential.
func (p *Product) Service(kind string) Client {
	p.w.T.Helper()
	if kind == resourceServer {
		return p.registered("https://files." + site(p.Name) + "/" + randomHex(4))
	}
	made := p.credential(kind)
	key := made.GetRawKey()
	if credentialHeaders[kind] == middleware.ProjectKeyHeader {
		key = made.GetPublicId() // It says which product a call is for, and opens nothing: its id is enough.
	}
	return p.serves(kind, key)
}

// credential makes a credential of the product, as the host's staff.
func (p *Product) credential(kind string) *pb.AdminCreateProjectCredentialResponse {
	p.w.T.Helper()
	made := Do(p.w, p.host.staffed().AdminCreateProjectCredential, &pb.AdminCreateProjectCredentialRequest{ProjectId: p.ID, Kind: kind})
	if _, secret, has := strings.Cut(made.GetRawKey(), "."); has {
		p.w.secret("the key of a "+kind, secret)
	}
	return made
}

// serves is a service that sends this key.
func (p *Product) serves(kind, key string) Client {
	p.w.T.Helper()
	header, known := credentialHeaders[kind]
	if !known {
		p.w.T.Fatalf("no service calls with a credential of the kind %q", kind)
	}
	return p.w.client(p.Host, oneHeader(header, key))
}

// registered is a service that checks what people send it with the server, registered under the address it is at.
func (p *Product) registered(resource string) Client {
	p.w.T.Helper()
	made := Do(p.w, p.host.staffed().AdminRegisterResourceServer, &pb.AdminRegisterResourceServerRequest{ProjectId: p.ID, Resource: resource})
	p.w.secret("the secret of a resource server", made.GetSecret())
	both := url.QueryEscape(made.GetResourceServer().GetResourceServerId()) + ":" + url.QueryEscape(made.GetSecret())
	return p.w.client(p.Host, oneHeader("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(both))))
}

// publishedKeys are the keys a product publishes, and the time of the World, for the verifier of its services.
type publishedKeys struct {
	clock *Clock
	keys  []jwt.PublicKey
}

func (k publishedKeys) Now() time.Time { return k.clock.Now() }

func (k publishedKeys) Keys() []jwt.PublicKey { return k.keys }

func (k publishedKeys) Get(kid string) (*rsa.PublicKey, bool) {
	at := slices.IndexFunc(k.keys, func(one jwt.PublicKey) bool { return one.KID == kid })
	if at < 0 {
		return nil, false
	}
	return k.keys[at].Key, true
}

// published fetches the keys as every service of the product does.
func (p *Product) published() publishedKeys {
	p.w.T.Helper()
	keys, err := p.fetchKeys(p.w.T.Context())
	if err != nil {
		p.w.T.Fatalf("fetching the keys of %s: %v", p.Name, err)
	}
	return publishedKeys{clock: p.w.Clock, keys: keys}
}

func (p *Product) fetchKeys(ctx context.Context) ([]jwt.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+p.Host+"/.well-known/jwks.json", http.NoBody)
	if err != nil {
		return nil, err
	}
	res, err := (&http.Client{Transport: p.w.transport(nil)}).Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }() // All of it was read, or reading it failed.
	if res.StatusCode != http.StatusOK {
		return nil, errors.New("the server answered " + res.Status)
	}
	body, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, err
	}
	return keysOf(body)
}

// keysOf reads a set of published keys.
func keysOf(set []byte) ([]jwt.PublicKey, error) {
	read, err := jwk.Parse(set)
	if err != nil {
		return nil, fmt.Errorf("reading a set of keys: %w", err)
	}
	keys := make([]jwt.PublicKey, 0, read.Len())
	for i := range read.Len() {
		one, _ := read.Key(i)
		var public rsa.PublicKey
		if err := one.Raw(&public); err != nil {
			return nil, fmt.Errorf("reading the key %s: %w", one.KeyID(), err)
		}
		keys = append(keys, jwt.PublicKey{KID: one.KeyID(), Key: &public})
	}
	return keys, nil
}

// read checks a token with these keys as a service of the product does, and returns its claims.
func (p *Product) read(token string, keys jwt.KeyProvider) (identity.Claims, error) {
	claims, err := jwt.VerifyRequestToken(token, keys, audience, true)
	switch {
	case err != nil:
		return identity.Claims{}, err
	case claims.Issuer != issuerURL:
		return identity.Claims{}, fmt.Errorf("it is from the issuer %q", claims.Issuer)
	case claims.Project != p.ID:
		return identity.Claims{}, fmt.Errorf("it is for the project %q", claims.Project)
	}
	return session.ClaimsOf(claims), nil
}

// Reads returns the claims of a token as a service of the product does that keeps no state: by the keys the product
// publishes, at the World's time. A token that says it is for one purpose, or past a company's rule, is returned as it
// is. WouldServe says what a service does with it.
func (p *Product) Reads(token string) identity.Claims {
	p.w.T.Helper()
	claims, err := p.read(token, p.published())
	if err != nil {
		p.w.T.Fatalf("a service of %s cannot take the token: %v", p.Name, err)
	}
	return claims
}

// WouldServe says whether a service of the product would serve this token for a company, or, with an empty tenantID,
// for what is the person's own.
func (p *Product) WouldServe(token, tenantID string) bool {
	p.w.T.Helper()
	claims, err := p.read(token, p.published())
	if err != nil || claims.Purpose != "" || claims.BreakGlass {
		return false
	}
	if tenantID == "" {
		return claims.Opens == jwt.OpensAccount
	}
	return claims.Tenant == tenantID
}
