//go:build e2e || load

package ways

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
)

const (
	// programServicePath is where a service says what it is, and whose people it serves (RFC 9728).
	programServicePath = "/.well-known/oauth-protected-resource"
	// programWorthPath is where a service asks what a token is worth (RFC 7662).
	programWorthPath = "/oauth/introspect"
	// programMostRead bounds what is read of any answer.
	programMostRead = 1 << 20
)

// ProgramService is a service of a product that programs act at, such as its messages. It believes no token by itself:
// it asks the product about each, and says to a program without one where to go.
type ProgramService struct {
	w       *World
	product *Product
	Server  *Server
	// Row is what the product keeps of it, and Secret what it asks with.
	Row    *pb.ResourceServer
	Secret string
	// network is where it asks from.
	network string

	mu sync.Mutex
	// told is what the product said last of each token, asked how often it asked, and served whom it did something for.
	told   map[string]programWorth
	asked  int
	served []programWorth
	// silent has it leave out where a program calls from.
	silent bool
}

// programWorth is what a service is told of a token (RFC 7662). Its own names for the fields are not grant.Worth's, so
// that a change of the wire is found.
type programWorth struct {
	Active     bool              `json:"active"`
	Issuer     string            `json:"iss"`
	Subject    string            `json:"sub"`
	Audience   string            `json:"aud"`
	Client     string            `json:"client_id"`
	ClientName string            `json:"client_name"`
	KnownBy    string            `json:"known_by"`
	Act        map[string]string `json:"act"`
	Grant      string            `json:"grant"`
	Scope      string            `json:"scope"`
	Kind       string            `json:"kind"`
	Email      string            `json:"email"`
	Proved     bool              `json:"email_verified"`
	Name       string            `json:"name"`
	Tenant     string            `json:"tenant"`
	Role       string            `json:"tenant_role"`
	Duties     []string          `json:"tenant_duties"`
	Owner      string            `json:"owner"`
	Minor      bool              `json:"is_minor"`
	ByHand     bool              `json:"made_by_hand"`
	Issued     int64             `json:"iat"`
	Expires    int64             `json:"exp"`
	Lasts      int               `json:"cache_seconds"`

	// from is where the token was used from, and until how long this is believed of it there.
	from  string
	until time.Time
}

// ProgramScope is one thing a service lets programs do, in English and German.
func ProgramScope(scope, english, german string, changes, byDefault bool) *pb.ResourceServerScope {
	return &pb.ResourceServerScope{Scope: scope, Labels: map[string]string{"en": english, "de": german}, Changes: changes, ByDefault: byDefault}
}

// AddProgramService registers a service of the product, as its owner does, and puts it at an address of its own. With
// no scopes it has two: one to read, which is given to whoever names none, and one that changes something.
func (p *Product) AddProgramService(name string, scopes ...*pb.ResourceServerScope) *ProgramService {
	p.w.T.Helper()
	if len(scopes) == 0 {
		of := appSlug(name)
		scopes = []*pb.ResourceServerScope{
			ProgramScope(of+":read", "Read what is in "+name, "Lesen, was in "+name+" steht", false, true),
			ProgramScope(of+":write", "Change what is in "+name, "Ändern, was in "+name+" steht", true, false),
		}
	}
	return p.addProgramService(name, &pb.ResourceServerSettings{Name: name, Scopes: scopes})
}

// addProgramService is AddProgramService with settings as they are, also of a service that lets programs do nothing.
func (p *Product) addProgramService(name string, settings *pb.ResourceServerSettings) *ProgramService {
	p.w.T.Helper()
	s := &ProgramService{w: p.w, product: p, network: p.w.newNetwork(), told: map[string]programWorth{}}
	s.Server = p.w.Outside.Serve(appSlug(name)+"."+site(p.Name), s)
	made := Do(p.w, p.signedInOwner().RegisterProjectResourceServer, &pb.RegisterProjectResourceServerRequest{
		ProjectId: p.ID, Resource: s.Server.URL, Settings: settings,
	})
	if made.GetSecret() == "" || made.GetResourceServer().GetResource() != s.Server.URL {
		p.w.T.Fatalf("the service %s was registered as %s and got a secret: %t",
			name, inWords(made.GetResourceServer()), made.GetSecret() != "")
	}
	s.keeps(made.GetResourceServer(), made.GetSecret())
	return s
}

// keeps is what the product answered to whoever registered or changed the service. secret is empty where it stayed what
// it was.
func (s *ProgramService) keeps(row *pb.ResourceServer, secret string) {
	if secret != "" {
		s.w.secret("the secret of the service "+row.GetSettings().GetName(), secret)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Row = row
	if secret != "" {
		s.Secret = secret
	}
}

// ServeHTTP says what the service is, and does what a program asks for a scope. The scope a request needs is in its
// path.
//
// It answers on goroutines of its own, so nothing here fails the test: what is wrong is said in the answer.
func (s *ProgramService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == programServicePath {
		programJSON(w, http.StatusOK, map[string]any{
			"resource": s.Server.URL, "resource_name": s.name(), "authorization_servers": []string{"https://" + s.product.Host},
			"scopes_supported": s.scopes(), "bearer_methods_supported": []string{"header"},
		})
		return
	}
	token, has := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !has || token == "" {
		s.sendsAway(w, http.StatusUnauthorized)
		return
	}
	worth, err := s.asks(r, token)
	if err != nil {
		http.Error(w, "the service could not ask what a token is worth: "+err.Error(), http.StatusInternalServerError)
		return
	}
	needs := strings.TrimPrefix(r.URL.Path, "/")
	given := strings.Fields(worth.Scope)
	switch {
	case !worth.Active:
		s.sendsAway(w, http.StatusUnauthorized, `error="invalid_token"`)
	case worth.Audience != s.Server.URL:
		http.Error(w, "the service was told that a token for another one is good here", http.StatusInternalServerError)
	case !slices.Contains(given, needs):
		s.sendsAway(w, http.StatusForbidden, `error="insufficient_scope"`, `scope="`+strings.Join(s.withAlso(given, needs), " ")+`"`)
	default:
		s.mu.Lock()
		s.served = append(s.served, worth)
		s.mu.Unlock()
		programJSON(w, http.StatusOK, worth)
	}
}

// name is what the service is called now.
func (s *ProgramService) name() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Row.GetSettings().GetName()
}

// scopes are all that the service lets programs do now, in its order.
func (s *ProgramService) scopes() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	names := []string{}
	for _, scope := range s.Row.GetSettings().GetScopes() {
		names = append(names, scope.GetScope())
	}
	return names
}

// withAlso are the scopes that a program has, and the one it needs too: it asks for all of them, as what it is given next
// takes the place of what it has.
func (s *ProgramService) withAlso(given []string, needs string) []string {
	return slices.DeleteFunc(s.scopes(), func(scope string) bool { return scope != needs && !slices.Contains(given, scope) })
}

// sendsAway says to a program that it may not, and where it finds whom to ask (RFC 6750, RFC 9728).
func (s *ProgramService) sendsAway(w http.ResponseWriter, status int, says ...string) {
	says = append(says, `resource_metadata="`+s.Server.URL+programServicePath+`"`)
	w.Header().Set("WWW-Authenticate", "Bearer "+strings.Join(says, ", "))
	w.WriteHeader(status)
}

// programJSON answers with a value. A caller that left meanwhile is nobody's trouble.
func programJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

// asks is what the product says of a token, asked again only after the time it named, and for another network at once.
func (s *ProgramService) asks(r *http.Request, token string) (programWorth, error) {
	from, now := r.Header.Get(appNetworkHeader), s.w.Clock.Now()
	s.mu.Lock()
	known, has := s.told[token]
	id, secret, silent := s.Row.GetResourceServerId(), s.Secret, s.silent
	s.mu.Unlock()
	if has && known.from == from && now.Before(known.until) {
		return known, nil
	}

	form := url.Values{"token": {token}}
	if !silent {
		form.Set("client_address", from)
	}
	ask, err := http.NewRequestWithContext(r.Context(), http.MethodPost, "https://"+s.product.Host+programWorthPath, strings.NewReader(form.Encode()))
	if err != nil {
		return programWorth{}, fmt.Errorf("ask what a token is worth: %w", withoutAddress(err))
	}
	ask.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ask.Header.Set("X-Forwarded-For", s.network)
	ask.SetBasicAuth(url.QueryEscape(id), url.QueryEscape(secret))
	res, err := (&http.Client{Transport: s.w.transport(nil), Timeout: answersWithin, CheckRedirect: staysThere}).Do(ask)
	if err != nil {
		return programWorth{}, fmt.Errorf("ask what a token is worth: %w", withoutAddress(err))
	}
	defer func() { _ = res.Body.Close() }()
	text, err := io.ReadAll(io.LimitReader(res.Body, programMostRead))
	if err != nil {
		return programWorth{}, fmt.Errorf("read what a token is worth: %w", err)
	}
	worth, err := programWorthIn(res.StatusCode, text)
	if err != nil {
		return programWorth{}, err
	}
	worth.from = from
	if worth.Active {
		worth.until = now.Add(time.Duration(worth.Lasts) * time.Second)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.told[token] = worth
	s.asked++
	return worth, nil
}

// errProgramWorthless is an answer that says why a token is worth nothing, or whose it was.
var errProgramWorthless = errors.New("the product says more of a token that is worth nothing than that")

// programWorthIn reads the answer to a service.
func programWorthIn(status int, text []byte) (programWorth, error) {
	if status != http.StatusOK {
		var refused programRefused
		_ = json.Unmarshal(text, &refused) // A page of an error has no word, and its status says enough.
		return programWorth{}, fmt.Errorf("the product answered with status %d %s", status, refused.Word)
	}
	var says map[string]any
	if err := json.Unmarshal(text, &says); err != nil {
		return programWorth{}, fmt.Errorf("read what a token is worth: %w", err)
	}
	var worth programWorth
	if err := json.Unmarshal(text, &worth); err != nil {
		return programWorth{}, fmt.Errorf("read what a token is worth: %w", err)
	}
	if !worth.Active && len(says) != 1 {
		return programWorth{}, errProgramWorthless
	}
	return worth, nil
}

// last is whom the service did something for last, and as what program.
func (s *ProgramService) last() programWorth {
	s.w.T.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.served) == 0 {
		s.w.T.Fatalf("the service at %s did nothing for anybody yet", s.Server.Name)
	}
	return s.served[len(s.served)-1]
}

// questions is how often the service has asked the product.
func (s *ProgramService) questions() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.asked
}

// says has the service leave out where programs call from, or say it again.
func (s *ProgramService) says(network bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.silent = !network
}

// Changed saves other settings of the service, as the product's owner does.
func (s *ProgramService) Changed(changes ...func(*pb.ResourceServerSettings)) {
	s.w.T.Helper()
	s.mu.Lock()
	before := s.Row
	s.mu.Unlock()
	settings := proto.CloneOf(before.GetSettings())
	for _, change := range changes {
		change(settings)
	}
	after := Do(s.w, s.product.signedInOwner().UpdateProjectResourceServer, &pb.UpdateProjectResourceServerRequest{
		ProjectId: s.product.ID, ResourceServerId: before.GetResourceServerId(), Settings: settings, ExpectedRevision: before.GetRevision(),
	}).GetResourceServer()
	if after.GetRevision() <= before.GetRevision() {
		s.w.T.Errorf("the service %s was changed, and is still at revision %d", settings.GetName(), after.GetRevision())
	}
	s.keeps(after, "")
}
