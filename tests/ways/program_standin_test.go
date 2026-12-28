//go:build e2e || load

package ways

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/observability"
)

const (
	// programStandLasts is how long a token of the stand-in is good, and programStandEvery how long a program with a
	// code waits between two questions.
	programStandLasts = 300 * time.Second
	programStandEvery = 5 * time.Second
	// programStandAway is a scope that no service of the stand-in has.
	programStandAway = "other:read"
)

// programStand stands for a product that takes programs. It follows the standards and shares nothing with the service,
// so a program that gets on with it knows the standards and not this service. Whatever it says can be changed, to see
// what a program does then: a value of nil takes a word away.
type programStand struct {
	identityv1connect.UnimplementedIdentityServiceHandler
	w *World

	mu sync.Mutex
	// metadata, answer, tokens, codes and worth change what it says of itself, in an answer, with tokens, with a code
	// to show, and to a service.
	metadata, answer, tokens, codes, worth map[string]any
	// stored leaves out that nothing on the way may keep a token. leads is where a browser goes that comes to ask, and
	// empty for the page for programs. revoked is the status of whoever says that they are done.
	stored  bool
	leads   string
	revoked int
	// keeps has it leave out the secret of a service, and stays the revision of one that is changed.
	keeps, stays bool

	services   []*pb.ResourceServer
	secrets    map[string]string
	registered []map[string]any
	asks       []*programStandAsk
	grants     []*programStandGrant
	// proved is how each program said who it is, asked what each came to ask with, and seen where services say that
	// tokens are used from.
	proved []string
	asked  []url.Values
	seen   []string
	// called is the name of the one person there is. company is a company of theirs, which lets programs do only offers.
	called, company string
	offers          []string
	said            []*pb.AnswerProgramRequest
}

// programStandAsk is one request, until somebody took its tokens.
type programStandAsk struct {
	id, host, client, back, state, challenge, resource string
	// shown and poll are the codes of a program with no browser, and code what a yes gives to one that has a browser.
	shown, poll, code string
	scopes            []string
	revision          int64
	answered, yes     bool
	taken             bool
	polled            time.Time
	says              *pb.AnswerProgramRequest
}

// programStandGrant is what a program may do.
type programStandGrant struct {
	client, resource, access, refresh, tenant, as string
	scopes                                        []string
	until                                         time.Time
	over                                          bool
}

// programWorld is a World with a product that takes programs, and nothing of the service.
func programWorld(t *testing.T) (*World, *programStand) {
	t.Helper()
	w := &World{T: t, Clock: newClock(), Log: newLog(t), Outside: newOutside(t)}
	h := &hosting{w: w}
	w.Product = h.product("p-1", "Harbour")
	h.takes(w.Product)
	w.Product.Owner, w.Product.ownerSince = w.Person("owner@harbour.example").Device("Office"), w.Clock.Now()
	s := &programStand{w: w, secrets: map[string]string{}, called: "Alice", revoked: http.StatusOK}
	w.nodes = []*Node{worldNode(t, w, s.handler())}
	return w, s
}

// programAlice is the one person of the stand-in, at a device.
func programAlice(w *World) *Device { return w.Person("alice@acme.example").Device("Laptop") }

// programStandsAlone is a program that is an app, with nobody who registered it.
func programStandsAlone(w *World, s *programStand) *Program {
	const secret = "a secret of the app + one"
	s.mu.Lock()
	s.secrets["app-1"] = secret
	s.mu.Unlock()
	g := &Program{w: w, product: w.Product, Name: "Board", Kind: AsAnApp, near: w.newNetwork()}
	g.actsAs(&App{w: w, product: w.Product, Secret: secret, Client: &pb.OIDCClient{ClientId: "app-1"}, Server: w.Outside.Serve("board.example", http.NotFoundHandler())})
	return g
}

// programChanged puts other values in the place of the usual ones, and takes away those that are nil.
func programChanged(says, changed map[string]any) map[string]any {
	maps.Copy(says, changed)
	maps.DeleteFunc(says, func(_ string, value any) bool { return value == nil })
	return says
}

// handler is everything a program, a service or a person asks the stand-in. It writes the last line of every call after
// its answer, as the service does.
func (s *programStand) handler() http.Handler {
	page := func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<p>A page</p>")) }
	_, calls := identityv1connect.NewIdentityServiceHandler(s)
	mux := http.NewServeMux()
	mux.Handle("/", calls)
	mux.HandleFunc("GET "+programServerPath, s.saysOfItself)
	mux.HandleFunc("GET /oauth/authorize", s.takesARequest)
	mux.HandleFunc("GET "+programAskPage, page)
	mux.HandleFunc("GET /oauth/sign-in", page)
	mux.HandleFunc("POST /oauth/register", s.registers)
	mux.HandleFunc("POST /oauth/device_authorization", s.givesCodes)
	mux.HandleFunc("POST /oauth/token", s.givesTokens)
	mux.HandleFunc("POST /oauth/revoke", s.ends)
	mux.HandleFunc("POST "+programWorthPath, s.saysWorth)
	log := zap.New(s.w.Log.core)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		mux.ServeHTTP(w, r)
		log.Info("request", zap.String(observability.TraceIDLogField, worldTrace(r.Header)))
	})
}

func (s *programStand) saysOfItself(w http.ResponseWriter, r *http.Request) {
	at := "https://" + r.Host
	programJSON(w, http.StatusOK, programChanged(map[string]any{
		"issuer": at, "authorization_endpoint": at + "/oauth/authorize", "token_endpoint": at + "/oauth/token",
		"registration_endpoint": at + "/oauth/register", "revocation_endpoint": at + "/oauth/revoke",
		"device_authorization_endpoint":                  at + "/oauth/device_authorization",
		"token_endpoint_auth_methods_supported":          []string{"none", "private_key_jwt", "client_secret_basic"},
		"code_challenge_methods_supported":               []string{"S256"},
		"client_id_metadata_document_supported":          true,
		"authorization_response_iss_parameter_supported": true,
	}, s.metadata))
}

// registers takes every program that is on somebody's computer.
func (s *programStand) registers(w http.ResponseWriter, r *http.Request) {
	var says map[string]any
	if err := json.NewDecoder(r.Body).Decode(&says); err != nil {
		programStandRefuses(w, http.StatusBadRequest, "invalid_client_metadata")
		return
	}
	backs, _ := says["redirect_uris"].([]any)
	if slices.ContainsFunc(backs, func(back any) bool { return strings.HasPrefix(back.(string), "https:") }) {
		programStandRefuses(w, http.StatusBadRequest, "invalid_redirect_uri")
		return
	}
	s.registered = append(s.registered, says)
	programJSON(w, http.StatusCreated, map[string]any{"client_id": "reg-" + strconv.Itoa(len(s.registered))})
}

func programStandRefuses(w http.ResponseWriter, status int, word string) {
	programJSON(w, status, map[string]string{"error": word, "error_description": "The stand-in does not take this."})
}

func (s *programStand) takesARequest(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	s.asked = append(s.asked, q)
	a := &programStandAsk{
		id: "ask-" + randomHex(4), host: r.Host, client: q.Get("client_id"), back: q.Get("redirect_uri"), state: q.Get("state"),
		challenge: q.Get("code_challenge"), resource: q.Get("resource"), scopes: strings.Fields(q.Get("scope")), revision: 1,
	}
	service := s.service(a.resource)
	switch {
	case s.leads != "":
		http.Redirect(w, r, s.leads, http.StatusSeeOther)
		return
	case service == nil || a.client == "" || q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256":
		http.Error(w, "nobody can answer this program", http.StatusBadRequest)
		return
	case slices.Contains(a.scopes, programStandAway):
		http.Redirect(w, r, s.comesBack(a, "error", "invalid_scope"), http.StatusSeeOther)
		return
	}
	s.waits(a, service)
	http.Redirect(w, r, programAskPage+"?request_id="+a.id, http.StatusSeeOther)
}

// waits puts a request to the person: for the scopes it names, or for those a service gives to whoever names none.
func (s *programStand) waits(a *programStandAsk, service *pb.ResourceServer) {
	names := len(a.scopes) > 0
	for _, scope := range service.GetSettings().GetScopes() {
		if scope.GetByDefault() && !names {
			a.scopes = append(a.scopes, scope.GetScope())
		}
	}
	s.asks = append(s.asks, a)
}

// comesBack is the address an answer goes to, with who answers.
func (s *programStand) comesBack(a *programStandAsk, name, value string) string {
	says := programChanged(map[string]any{name: value, "state": a.state, "iss": "https://" + a.host}, s.answer)
	q := url.Values{}
	for word, value := range says {
		q.Set(word, value.(string))
	}
	return a.back + "?" + q.Encode()
}

func (s *programStand) service(resource string) *pb.ResourceServer {
	at := slices.IndexFunc(s.services, func(one *pb.ResourceServer) bool { return one.GetResource() == resource })
	if at < 0 {
		return nil
	}
	return s.services[at]
}

// ask is the first request that fits.
func (s *programStand) ask(fits func(*programStandAsk) bool) *programStandAsk {
	at := slices.IndexFunc(s.asks, fits)
	if at < 0 {
		return nil
	}
	return s.asks[at]
}

// who is the program that sent a form, or "" for one that does not prove it.
func (s *programStand) who(r *http.Request) string {
	id, secret, basic := r.BasicAuth()
	if basic {
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
		s.proved = append(s.proved, "secret")
		if s.secrets[id] != secret || r.PostFormValue("client_id") != "" {
			return ""
		}
		return id
	}
	how := "none"
	if r.PostFormValue("client_assertion") != "" && r.PostFormValue("client_assertion_type") == programSigned {
		how = "signed"
	}
	s.proved = append(s.proved, how)
	return r.PostFormValue("client_id")
}

func (s *programStand) givesCodes(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	service, client := s.service(r.PostFormValue("resource")), s.who(r)
	if service == nil || client == "" {
		programStandRefuses(w, http.StatusBadRequest, "invalid_request")
		return
	}
	a := &programStandAsk{
		id: "ask-" + randomHex(4), host: r.Host, client: client, resource: service.GetResource(),
		scopes: strings.Fields(r.PostFormValue("scope")), revision: 1, shown: strings.ToUpper(randomHex(4)), poll: randomHex(16),
	}
	s.waits(a, service)
	programJSON(w, http.StatusOK, programChanged(map[string]any{
		"device_code": a.poll, "user_code": a.shown, "verification_uri": "https://" + r.Host + "/oauth/device",
		"expires_in": 600, "interval": int(programStandEvery / time.Second),
	}, s.codes))
}

func (s *programStand) givesTokens(w http.ResponseWriter, r *http.Request) {
	if !s.stored {
		w.Header().Set("Cache-Control", "no-store")
	}
	client := s.who(r)
	if client == "" {
		w.Header().Set("WWW-Authenticate", "Basic")
		programStandRefuses(w, http.StatusUnauthorized, "invalid_client")
		return
	}
	var g *programStandGrant
	var word string
	switch r.PostFormValue("grant_type") {
	case "authorization_code":
		g, word = s.trades(r, client)
	case programByCode:
		g, word = s.polls(r, client)
	case "refresh_token":
		g, word = s.renews(r, client)
	default:
		word = "unsupported_grant_type"
	}
	if word != "" {
		programStandRefuses(w, http.StatusBadRequest, word)
		return
	}
	g.access, g.refresh, g.until = "at-"+randomHex(8), "rt-"+randomHex(8), s.w.Clock.Now().Add(programStandLasts)
	says := programChanged(map[string]any{
		"access_token": g.access, "refresh_token": g.refresh, "token_type": "Bearer", "scope": strings.Join(g.scopes, " "),
		"expires_in": int(programStandLasts / time.Second),
	}, s.tokens)
	g.refresh, _ = says["refresh_token"].(string)
	programJSON(w, http.StatusOK, says)
}

func (s *programStand) trades(r *http.Request, client string) (*programStandGrant, string) {
	code := r.PostFormValue("code")
	a := s.ask(func(one *programStandAsk) bool { return code != "" && one.code == code })
	proof := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
	switch {
	case a == nil || a.taken || a.client != client || a.back != r.PostFormValue("redirect_uri") || a.resource != r.PostFormValue("resource"):
		return nil, "invalid_grant"
	case a.challenge != base64.RawURLEncoding.EncodeToString(proof[:]):
		return nil, "invalid_grant"
	default:
		return s.lets(a), ""
	}
}

func (s *programStand) polls(r *http.Request, client string) (*programStandGrant, string) {
	poll, now := r.PostFormValue("device_code"), s.w.Clock.Now()
	a := s.ask(func(one *programStandAsk) bool { return poll != "" && one.poll == poll })
	if a == nil || a.taken || a.client != client {
		return nil, "invalid_grant"
	}
	soon := now.Sub(a.polled) < programStandEvery
	a.polled = now
	switch {
	case soon:
		return nil, "slow_down"
	case !a.answered:
		return nil, "authorization_pending"
	case !a.yes:
		return nil, "access_denied"
	default:
		return s.lets(a), ""
	}
}

// lets is the grant of a request that was answered with yes, for the one who takes it first.
func (s *programStand) lets(a *programStandAsk) *programStandGrant {
	a.taken = true
	g := &programStandGrant{
		client: a.client, resource: a.resource, scopes: a.says.GetScopes(), tenant: a.says.GetTenantId(), as: a.says.GetActsAsUserId(),
	}
	s.grants = append(s.grants, g)
	return g
}

func (s *programStand) renews(r *http.Request, client string) (*programStandGrant, string) {
	token, scopes := r.PostFormValue("refresh_token"), strings.Fields(r.PostFormValue("scope"))
	at := slices.IndexFunc(s.grants, func(g *programStandGrant) bool {
		return token != "" && g.refresh == token && g.client == client && !g.over
	})
	if at < 0 {
		return nil, "invalid_grant"
	}
	g := s.grants[at]
	if slices.ContainsFunc(scopes, func(scope string) bool { return !slices.Contains(g.scopes, scope) }) {
		return nil, "invalid_scope"
	}
	if len(scopes) > 0 {
		g.scopes = scopes
	}
	return g, ""
}

// ends answers with a page of nothing, whatever the token was.
func (s *programStand) ends(w http.ResponseWriter, r *http.Request) {
	token, client := r.PostFormValue("token"), s.who(r)
	if s.revoked != http.StatusOK {
		programStandRefuses(w, s.revoked, "invalid_request")
		return
	}
	for _, g := range s.grants {
		g.over = g.over || g.client == client && (g.refresh == token || g.access == token)
	}
}

func (s *programStand) saysWorth(w http.ResponseWriter, r *http.Request) {
	id, secret, _ := r.BasicAuth()
	at := slices.IndexFunc(s.services, func(one *pb.ResourceServer) bool { return one.GetResourceServerId() == id })
	if at < 0 || s.secrets[id] != secret {
		programStandRefuses(w, http.StatusUnauthorized, "invalid_client")
		return
	}
	s.seen = append(s.seen, r.PostFormValue("client_address"))
	token, resource := r.PostFormValue("token"), s.services[at].GetResource()
	of := slices.IndexFunc(s.grants, func(g *programStandGrant) bool {
		return g.access == token && g.resource == resource && !g.over && s.w.Clock.Now().Before(g.until)
	})
	says := map[string]any{"active": false}
	if of >= 0 {
		g := s.grants[of]
		says = map[string]any{
			"active": true, "iss": "https://" + r.Host, "sub": cmp.Or(g.as, "u-1"), "aud": g.resource, "client_id": g.client,
			"scope": strings.Join(g.scopes, " "), "tenant": g.tenant, "exp": g.until.Unix(), "cache_seconds": 10,
		}
	}
	programJSON(w, http.StatusOK, programChanged(says, s.worth))
}

func (s *programStand) GetCurrentUser(context.Context, *connect.Request[pb.GetCurrentUserRequest]) (*connect.Response[pb.GetCurrentUserResponse], error) {
	return connect.NewResponse(&pb.GetCurrentUserResponse{User: &pb.User{Id: "u-1", Name: s.called}}), nil
}

func (s *programStand) UpdateProfile(_ context.Context, r *connect.Request[pb.UpdateProfileRequest]) (*connect.Response[pb.UpdateProfileResponse], error) {
	s.called = r.Msg.GetName()
	return connect.NewResponse(&pb.UpdateProfileResponse{User: &pb.User{Id: "u-1", Name: s.called}}), nil
}

func (s *programStand) RegisterProjectResourceServer(
	_ context.Context, r *connect.Request[pb.RegisterProjectResourceServerRequest],
) (*connect.Response[pb.RegisterProjectResourceServerResponse], error) {
	made := &pb.ResourceServer{
		ResourceServerId: "rs-" + strconv.Itoa(len(s.services)+1), Resource: r.Msg.GetResource(), Settings: r.Msg.GetSettings(), Revision: 1,
	}
	s.services = append(s.services, made)
	answer := &pb.RegisterProjectResourceServerResponse{ResourceServer: made}
	if !s.keeps {
		answer.Secret = "secret-" + randomHex(8)
	}
	s.secrets[made.GetResourceServerId()] = answer.GetSecret()
	return connect.NewResponse(answer), nil
}

func (s *programStand) UpdateProjectResourceServer(
	_ context.Context, r *connect.Request[pb.UpdateProjectResourceServerRequest],
) (*connect.Response[pb.UpdateProjectResourceServerResponse], error) {
	at := slices.IndexFunc(s.services, func(one *pb.ResourceServer) bool { return one.GetResourceServerId() == r.Msg.GetResourceServerId() })
	if at < 0 || s.services[at].GetRevision() != r.Msg.GetExpectedRevision() {
		return nil, connect.NewError(connect.CodeAborted, errors.New("the service was changed meanwhile"))
	}
	before := s.services[at]
	after := &pb.ResourceServer{
		ResourceServerId: before.GetResourceServerId(), Resource: before.GetResource(), Settings: r.Msg.GetSettings(), Revision: before.GetRevision() + 1,
	}
	if s.stays {
		after.Revision = before.GetRevision()
	}
	s.services[at] = after
	return connect.NewResponse(&pb.UpdateProjectResourceServerResponse{ResourceServer: after}), nil
}

// GetAskingProgram shows a request. Each look makes its revision another one, so that an answer which does not look
// first is found.
func (s *programStand) GetAskingProgram(
	_ context.Context, r *connect.Request[pb.GetAskingProgramRequest],
) (*connect.Response[pb.GetAskingProgramResponse], error) {
	a := s.ask(func(one *programStandAsk) bool {
		return one.id == r.Msg.GetRequestId() || r.Msg.GetCode() != "" && one.shown == r.Msg.GetCode()
	})
	if a == nil {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("there is no such request"))
	}
	a.revision++
	settings := s.service(a.resource).GetSettings()
	service := &pb.ProgramService{Resource: a.resource, Name: settings.GetName()}
	for _, scope := range a.scopes {
		service.Scopes = append(service.Scopes, &pb.ProgramScope{Scope: scope, Label: "What it does with " + scope})
	}
	open := pb.ProgramPlaceState_PROGRAM_PLACE_STATE_OPEN
	places := []*pb.ProgramPlace{{State: open, Scopes: a.scopes}}
	if s.company != "" {
		places = append(places, &pb.ProgramPlace{Tenant: &pb.TenantLook{TenantId: s.company, Name: "Acme"}, State: open, Scopes: s.offers})
	}
	return connect.NewResponse(&pb.GetAskingProgramResponse{
		RequestId: a.id, Revision: a.revision, Service: service, Places: places, ByCode: a.shown != "",
	}), nil
}

func (s *programStand) AnswerProgram(
	_ context.Context, r *connect.Request[pb.AnswerProgramRequest],
) (*connect.Response[pb.AnswerProgramResponse], error) {
	a := s.ask(func(one *programStandAsk) bool { return one.id == r.Msg.GetRequestId() })
	if a == nil || a.revision != r.Msg.GetExpectedRevision() {
		return nil, connect.NewError(connect.CodeAborted, errors.New("the request is another one now"))
	}
	s.said = append(s.said, r.Msg)
	a.answered, a.yes, a.says, a.code = true, r.Msg.GetYes(), r.Msg, randomHex(16)
	switch {
	case a.shown != "":
		return connect.NewResponse(&pb.AnswerProgramResponse{}), nil
	case a.yes:
		return connect.NewResponse(&pb.AnswerProgramResponse{RedirectUri: s.comesBack(a, "code", a.code)}), nil
	default:
		return connect.NewResponse(&pb.AnswerProgramResponse{RedirectUri: s.comesBack(a, "error", "access_denied")}), nil
	}
}
