package app

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/app/ui"
	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/apps/apppages"
	identityconnect "github.com/elloloop/identity/internal/connect"
	"github.com/elloloop/identity/internal/grant"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

const (
	routesForm = "application/x-www-form-urlencoded"
	routesCall = "/" + identityv1connect.IdentityServiceName + "/"
	// routesHere is Alice's session in the default project, and routesBobs is Bob's.
	routesHere, routesBobs = "alice-here", "bob-here"
)

// routesWorld is a database with people, a company they work at and a session of two of them. Its clock stands at
// hostTime, and every token is dated and checked by that clock.
func routesWorld(t *testing.T) *workWorld {
	t.Helper()
	w := newWorkWorld(t)
	w.clock.Store(hostTime.UnixMilli())
	w.deps.Signer = jwttest.NewSigner(t, "routes", jwttest.Options{Now: w.deps.Clock})
	for _, statement := range slices.Concat([]string{workPeople}, workNames, []string{
		`INSERT INTO sessions (id, project_id, sid, user_id, created_at_ms)
			VALUES ('alice-here', @project, 'alice-here', 'alice', @now), ('bob-here', @project, 'bob-here', 'bob', @now)`,
		`INSERT INTO session_proofs (project_id, sid, attempt_id, identifier_id, way, proved_at_ms)
			VALUES (@project, 'alice-here', 'one', 'alice-mail', 'email_code', @now)`,
	}) {
		w.exec(t, wiringDefaultProject, statement)
	}
	return w
}

// routesEverything is that world for a server on which all is on that a host can turn on, with a project that uses it.
func routesEverything(t *testing.T) *workWorld {
	t.Helper()
	w := routesWorld(t)
	areasEverything(&w.deps)
	cfg := w.deps.Config
	cfg.OIDCProviderEnabled, cfg.SAMLIDPEnabled, cfg.AdminAPISecret = true, true, "an admin secret of the test"
	cfg.SAMLSigningKey, cfg.SAMLSigningCert = samlTestKeyCert(t)
	w.exec(t, wiringDefaultProject,
		`UPDATE projects SET config_json = config_json || '{"oidc_provider":{"enabled":true}}'::jsonb WHERE id = @project`)
	w.exec(t, wiringDefaultProject, `UPDATE projects SET config_json = config_json || jsonb_build_object('ways',
		coalesce(config_json->'ways', '{}'::jsonb) || '{"programs":{"on":true}}'::jsonb) WHERE id = @project`)
	return w
}

// routesNames resolves host names by a table, and counts who asks for one.
type routesNames struct {
	service.ProjectResolver
	asked atomic.Int64
}

func (n *routesNames) ResolveByHostname(context.Context, string) (*service.ResolvedProject, error) {
	n.asked.Add(1)
	return nil, nil // Nobody has this name.
}

func (n *routesNames) ResolveByID(_ context.Context, projectID string) (*service.ResolvedProject, error) {
	n.asked.Add(1)
	return &service.ResolvedProject{ID: projectID}, nil
}

// routesNoRows is a server whose database nobody reaches. read is how often somebody tried, or looked for a project.
func routesNoRows(t *testing.T, change ...func(*Deps)) (s *startServer, read func() int64) {
	t.Helper()
	names := &routesNames{}
	s = &startServer{deps: areasGiven(t)}
	s.deps.ProjectResolver = names
	core, lines := observer.New(zapcore.InfoLevel)
	s.deps.Logger, s.lines = zap.New(core), lines
	for _, c := range change {
		c(&s.deps)
	}
	db, tried := areasNoDatabase(t)
	var err error
	s.h, err = hostOf(s.deps, db)
	require.NoError(t, err)
	s.a, err = makeAreas(t.Context(), s.deps, s.h)
	require.NoError(t, err)
	lines.TakeAll()
	return s, func() int64 { return tried.Load() + names.asked.Load() }
}

// routesServer is a whole server that listens nowhere: a test hands it a request and reads the answer.
type routesServer struct {
	http.Handler
	mux   *http.ServeMux
	front front
}

// routesServe puts a server together as the start does. calls answers the contract; for nil the server does itself.
func routesServe(t *testing.T, s *startServer, calls identityv1connect.IdentityServiceHandler) *routesServer {
	t.Helper()
	f, err := frontOf(s.deps, s.h)
	require.NoError(t, err)
	edge, err := edgeOf(s.h, s.a)
	require.NoError(t, err)
	passes, err := interceptorsOf(s.deps, s.h, edge)
	require.NoError(t, err)
	if calls == nil {
		calls, err = handlerOf(s.h, s.a)
		require.NoError(t, err)
	}
	served := &routesServer{mux: http.NewServeMux(), front: f}
	served.mux.Handle(identityv1connect.NewIdentityServiceHandler(calls, passes...))
	require.NoError(t, mount(served.mux, s.h, s.a))
	served.Handler, err = around(served.mux, s.deps, s.h, s.a, f)
	require.NoError(t, err)
	return served
}

// routesAround is a server whose every address answers with inner.
func routesAround(t *testing.T, s *startServer, inner http.HandlerFunc) http.Handler {
	t.Helper()
	f, err := frontOf(s.deps, s.h)
	require.NoError(t, err)
	served, err := around(inner, s.deps, s.h, s.a, f)
	require.NoError(t, err)
	return served
}

// routesRequest reads "METHOD target". What is posted is a form, and for a call of the contract an empty message.
func routesRequest(ask, body string) *http.Request {
	method, target, _ := strings.Cut(ask, " ")
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	switch {
	case strings.HasPrefix(target, routesCall):
		r = httptest.NewRequest(method, target, strings.NewReader("{}"))
		r.Header.Set("Content-Type", "application/json")
	case method == http.MethodPost:
		r.Header.Set("Content-Type", routesForm)
	}
	return r
}

func routesAnswer(server http.Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	server.ServeHTTP(w, r)
	return w
}

// routesAsk sends a request with no credential of any kind.
func routesAsk(server http.Handler, ask string) *httptest.ResponseRecorder {
	return routesAnswer(server, routesRequest(ask, ""))
}

// routesToken is a token of the default project, as a session of Alice has it. change makes it another.
func routesToken(t *testing.T, w *workWorld, change ...func(*jwt.Claims)) string {
	t.Helper()
	claims := jwt.Claims{
		Sub: "alice", SID: routesHere, Project: wiringDefaultProject, Tenant: w.deps.Config.DefaultTenantID,
		Role: identity.RoleMember, Opens: jwt.OpensAccount, AuthTime: w.clock.Load() / 1000,
	}
	for _, c := range change {
		c(&claims)
	}
	signed, err := w.deps.Signer.SignAccessToken(t.Context(), claims, 15*time.Minute)
	require.NoError(t, err)
	return signed
}

func routesOfTenant(id string) func(*jwt.Claims) { return func(c *jwt.Claims) { c.Tenant = id } }

func TestFrontOf(t *testing.T) {
	t.Parallel()

	t.Run("a whole one", func(t *testing.T) {
		t.Parallel()
		s, read := routesNoRows(t, areasEverything, func(d *Deps) { d.Config.TrustedProxies = "10.0.0.0/8, 192.0.2.1" })
		f, err := frontOf(s.deps, s.h)
		require.NoError(t, err)
		require.NotNil(t, s.h.cache)
		assert.Len(t, f.trusted, 2)
		assert.NotEmpty(t, f.limits)
		assert.Same(t, s.h.signer, f.tokens.Keys)
		assert.Same(t, s.h.cache, f.tokens.Sessions)
		assert.Zero(t, read())
	})

	t.Run("proxies that cannot be read stop the start", func(t *testing.T) {
		t.Parallel()
		s, _ := routesNoRows(t, func(d *Deps) { d.Config.TrustedProxies = "10.0.0.0/8, the office" })
		_, err := frontOf(s.deps, s.h)
		require.ErrorContains(t, err, "GATEWAY_TRUSTED_PROXIES")
		assert.ErrorContains(t, err, "the office", "it names the entry")
	})
}

func TestTokensOf(t *testing.T) {
	t.Parallel()
	served := func(t *testing.T) (*workWorld, *startServer, func(bearer, projectID string) middleware.Verified) {
		t.Helper()
		w := routesWorld(t)
		w.deps.Config.TenantSelectionEnabled, w.deps.Config.TenantStatusCacheTTLSeconds = true, 30
		s := newStartServer(t, w)
		tokens, err := tokensOf(s.deps, s.h)
		require.NoError(t, err)
		return w, s, func(bearer, projectID string) middleware.Verified {
			return tokens.Verify(keptIn(t, projectID), bearer, projectID, "/identity.v1.IdentityService/ListMySessions")
		}
	}

	t.Run("whose token is taken", func(t *testing.T) {
		t.Parallel()
		w, _, verify := served(t)
		for name, tc := range map[string]struct {
			tenant, project string
			refused         refusal.Reason
		}{
			"the project's own":         {tenant: w.deps.Config.DefaultTenantID, project: wiringDefaultProject},
			"a company's":               {tenant: "acme", project: wiringDefaultProject},
			"a company's nobody has":    {tenant: "nowhere", project: wiringDefaultProject, refused: refusal.TokenTenantRejected},
			"one of no company at all":  {project: wiringDefaultProject, refused: refusal.TokenTenantRejected},
			"another project's than it": {tenant: "acme", project: workDigests, refused: refusal.TokenProjectMismatch},
		} {
			v := verify(routesToken(t, w, routesOfTenant(tc.tenant)), tc.project)
			require.NoError(t, v.Err, name)
			assert.Equal(t, tc.refused, v.Refused, name)
			if tc.refused == "" {
				require.NotNil(t, v.Claims, name)
				assert.Equal(t, "alice", v.Claims.Sub, name)
				assert.Equal(t, tc.tenant, v.Claims.Tenant, name)
			}
		}
	})

	t.Run("a company that is suspended", func(t *testing.T) {
		t.Parallel()
		w, _, verify := served(t)
		inside := routesToken(t, w, routesOfTenant("acme"))
		require.Empty(t, verify(inside, wiringDefaultProject).Refused)

		w.exec(t, wiringDefaultProject, `UPDATE tenants SET status = 'suspended' WHERE project_id = @project AND id = 'acme'`)
		w.clock.Add(31_000)
		assert.Equal(t, refusal.TokenTenantRejected, verify(inside, wiringDefaultProject).Refused,
			"how a company stands is remembered for half a minute, by the clock of the host")
		assert.Empty(t, verify(routesToken(t, w), wiringDefaultProject).Refused, "the person's own space stays open")
	})

	t.Run("a session that ended", func(t *testing.T) {
		t.Parallel()
		w, s, verify := served(t)
		bearer := routesToken(t, w)
		require.Empty(t, verify(bearer, wiringDefaultProject).Refused)

		in, err := s.a.settings.With(t.Context(), wiringDefaultProject)
		require.NoError(t, err)
		require.NoError(t, s.a.session.Session(in, routesHere, identity.End{Why: "signed_out", By: "alice"}))
		assert.Equal(t, refusal.SessionRevoked, verify(bearer, wiringDefaultProject).Refused,
			"the server it was ended at does not go on remembering it")
	})

	t.Run("a token whose time is over", func(t *testing.T) {
		t.Parallel()
		w, _, verify := served(t)
		bearer := routesToken(t, w)
		w.clock.Add((15*time.Minute + time.Second).Milliseconds())
		assert.Equal(t, refusal.TokenExpired, verify(bearer, wiringDefaultProject).Refused)
	})
}

func TestEdgeOf(t *testing.T) {
	t.Parallel()

	t.Run("every call of the contract has its rule", func(t *testing.T) {
		t.Parallel()
		s, read := routesNoRows(t)
		edge, err := edgeOf(s.h, s.a)
		require.NoError(t, err)
		assert.NotNil(t, edge)
		assert.Zero(t, read())
	})

	t.Run("a call without one", func(t *testing.T) {
		t.Parallel()
		asks := maps.Clone(identity.Asks)
		delete(asks, "GetLook")
		delete(asks, "Logout")
		_, err := namesOf(asks)
		require.ErrorContains(t, err, "reading what each call asks")
		assert.ErrorContains(t, err, "GetLook has no row")
		assert.ErrorContains(t, err, "Logout has no row", "all of them are named at once")
	})

	t.Run("a rule without a call", func(t *testing.T) {
		t.Parallel()
		asks := maps.Clone(identity.Asks)
		asks["OpenEverything"] = identity.Rule{Ask: identity.AskNothing}
		_, err := namesOf(asks)
		assert.ErrorContains(t, err, "OpenEverything has a row")
	})
}

// routesCalls answers one older call, and counts how often it is reached.
type routesCalls struct {
	identityv1connect.UnimplementedIdentityServiceHandler
	reached atomic.Int64
}

func (c *routesCalls) ListLinkedIdentities(
	context.Context, *connect.Request[identitypb.ListLinkedIdentitiesRequest],
) (*connect.Response[identitypb.ListLinkedIdentitiesResponse], error) {
	c.reached.Add(1)
	return connect.NewResponse(&identitypb.ListLinkedIdentitiesResponse{}), nil
}

// routesCounted is how often a server counted an older call in the default project.
func routesCounted(t *testing.T, s *startServer, call string) (times float64) {
	t.Helper()
	registry, is := s.deps.MetricsRegistry.(*prometheus.Registry)
	require.True(t, is)
	families, err := registry.Gather()
	require.NoError(t, err)
	for _, family := range families {
		if family.GetName() != "identity_older_calls_total" {
			continue
		}
		for _, series := range family.GetMetric() {
			labels := map[string]string{}
			for _, label := range series.GetLabel() {
				labels[label.GetName()] = label.GetValue()
			}
			if labels["call"] == call && labels["project"] == wiringDefaultProject {
				times += series.GetCounter().GetValue()
			}
		}
	}
	return times
}

func TestInterceptorsOf(t *testing.T) {
	t.Parallel()
	const call = "ListLinkedIdentities"

	t.Run("a call is judged, counted and in the line of its request", func(t *testing.T) {
		t.Parallel()
		w := routesWorld(t)
		s, calls := newStartServer(t, w), &routesCalls{}
		server := routesServe(t, s, calls)
		last := func(line string) map[string]any {
			t.Helper()
			lines := s.lines.FilterMessage(line).All()
			require.NotEmpty(t, lines, line)
			return lines[len(lines)-1].ContextMap()
		}

		refused := routesAsk(server, "POST "+routesCall+call)
		assert.Equal(t, http.StatusUnauthorized, refused.Code, refused.Body)
		assert.Contains(t, refused.Body.String(), `"unauthenticated"`)
		assert.Zero(t, calls.reached.Load(), "what the gate refuses reaches nobody")
		assert.InDelta(t, 1, routesCounted(t, s, call), 0, "an app that is refused has not moved either")
		assert.Equal(t, "unauthenticated", last("older_call")["code"])
		assert.Equal(t, "unauthenticated", last("request")["result_code"])

		signedIn := routesRequest("POST "+routesCall+call, "")
		signedIn.Header.Set("Authorization", "Bearer "+routesToken(t, w))
		answered := routesAnswer(server, signedIn)
		assert.Equal(t, http.StatusOK, answered.Code, answered.Body)
		assert.EqualValues(t, 1, calls.reached.Load())
		assert.InDelta(t, 2, routesCounted(t, s, call), 0)
		assert.Equal(t, "ok", last("older_call")["code"])
		assert.Equal(t, "ok", last("request")["result_code"])
	})

	t.Run("a second count in one registry", func(t *testing.T) {
		t.Parallel()
		s, _ := routesNoRows(t)
		edge, err := edgeOf(s.h, s.a)
		require.NoError(t, err)
		_, err = interceptorsOf(s.deps, s.h, edge)
		require.NoError(t, err)
		_, err = interceptorsOf(s.deps, s.h, edge)
		assert.ErrorContains(t, err, "counting the calls of older apps")
	})
}

// routesUnanswered sends an empty request to one call of a handler, past the gate, and says why it is not answered.
// Any answer will do, a refusal too: the areas test what theirs is.
func routesUnanswered(ctx context.Context, handler reflect.Value, call string) (why string) {
	defer func() {
		if taken := recover(); taken != nil {
			why = fmt.Sprintf("%s panics: %v", call, taken)
		}
	}()
	method := handler.MethodByName(call)
	request := reflect.New(method.Type().In(1).Elem())
	message := request.Elem().FieldByName("Msg")
	message.Set(reflect.New(message.Type().Elem()))
	back := method.Call([]reflect.Value{reflect.ValueOf(ctx), request})
	// This is what the contract's own stub says for a call that nobody wrote. One that a host has not turned on says
	// something else.
	if err, _ := back[1].Interface().(error); err != nil && strings.Contains(err.Error(), "is not implemented") {
		return call + ": " + err.Error()
	}
	return ""
}

func TestHandlerOf(t *testing.T) {
	t.Parallel()

	t.Run("somebody answers every call of the contract", func(t *testing.T) {
		t.Parallel()
		s := newStartServer(t, routesEverything(t))
		calls, err := handlerOf(s.h, s.a)
		require.NoError(t, err)
		ctx, err := s.a.settings.With(t.Context(), wiringDefaultProject)
		require.NoError(t, err)
		ctx = service.WithProjectScope(ctx, &service.ProjectScope{
			ProjectID: wiringDefaultProject, StorageScopeID: wiringDefaultProject,
		})
		ctx = identity.WithCaller(ctx, identity.Caller{
			UserID: "alice", SID: routesHere, ProjectID: wiringDefaultProject, Network: "192.0.2.1",
			Claims: identity.Claims{Role: identity.RoleMember, Opens: jwt.OpensAccount},
		})

		contract, handler := reflect.TypeFor[identityv1connect.IdentityServiceHandler](), reflect.ValueOf(calls)
		assert.Equal(t, len(identity.Asks), contract.NumMethod())
		var unanswered []string
		for i := range contract.NumMethod() {
			call := contract.Method(i).Name
			ctx := identity.WithCaller(ctx, func() identity.Caller {
				caller := identity.CallerOf(ctx)
				caller.Procedure = routesCall + call
				return caller
			}())
			if why := routesUnanswered(ctx, handler, call); why != "" {
				unanswered = append(unanswered, why)
			}
		}
		assert.Empty(t, unanswered)
	})

	t.Run("an area that is not there is named", func(t *testing.T) {
		t.Parallel()
		s, _ := routesNoRows(t, areasEverything)
		s.a.words.Service = nil
		_, err := handlerOf(s.h, s.a)
		assert.EqualError(t, err, "nothing serves the handler: Looks, Words")
	})

	t.Run("a host whose console is off", func(t *testing.T) {
		t.Parallel()
		s, _ := routesNoRows(t, func(d *Deps) { d.Config.ConsoleEnabled = false })
		_, err := handlerOf(s.h, s.a)
		require.NoError(t, err)
		assert.Contains(t, unserved(identityconnect.Areas{}, true), "Console")
		assert.NotContains(t, unserved(identityconnect.Areas{}, false), "Console")
	})
}

// routesOne is an address of a server: who serves it, a request to try it with, and what a request passes there.
type routesOne struct {
	by, ask string
	// signIn says that it answers nobody without a credential.
	signIn bool
	// network says that it is counted by the network a request comes from, before anything is looked up for it.
	network bool
}

// routesNamed is every address of a server on which all is on, by its pattern on the mux. Each one is here because
// somebody thought about who may ask it, and how often. Whoever adds an address adds it here.
var routesNamed = map[string]routesOne{
	// The gate asks for each call what the table of the contract says, and each call has its own limit by network.
	routesCall: {by: "the contract", ask: "POST " + routesCall + "ListIdentifiers", signIn: true},

	apps.DiscoveryPath:  {by: "apps", ask: "GET " + apps.DiscoveryPath},
	apps.AuthorizePath:  {by: "apps", ask: "GET " + apps.AuthorizePath, network: true},
	apps.TokenPath:      {by: "apps", ask: "POST " + apps.TokenPath, network: true}, // It asks for the secret of an app that has one.
	apps.UserInfoPath:   {by: "apps", ask: "GET " + apps.UserInfoPath, signIn: true, network: true},
	apps.EndSessionPath: {by: "apps", ask: "GET " + apps.EndSessionPath, network: true},

	"GET " + apps.SAMLMetaPath:   {by: "apps", ask: "GET " + apps.SAMLMetaPath, network: true},
	"GET " + apps.SAMLSSOPath:    {by: "apps", ask: "GET " + apps.SAMLSSOPath},
	"POST " + apps.SAMLSSOPath:   {by: "apps", ask: "POST " + apps.SAMLSSOPath},
	"GET " + apps.SAMLAnswerPath: {by: "apps", ask: "GET " + apps.SAMLAnswerPath},
	"GET " + apps.SAMLSLOPath:    {by: "apps", ask: "GET " + apps.SAMLSLOPath},
	"POST " + apps.SAMLSLOPath:   {by: "apps", ask: "POST " + apps.SAMLSLOPath},

	// SAML's addresses of a company's app, with its client id in them.
	"GET " + apps.SAMLMetaPath + "/{app}": {by: "apps", ask: "GET " + apps.SAMLMetaPath + "/nobody", network: true},
	"GET " + apps.SAMLSSOPath + "/{app}":  {by: "apps", ask: "GET " + apps.SAMLSSOPath + "/nobody"},
	"POST " + apps.SAMLSSOPath + "/{app}": {by: "apps", ask: "POST " + apps.SAMLSSOPath + "/nobody"},
	"GET " + apps.SAMLSLOPath + "/{app}":  {by: "apps", ask: "GET " + apps.SAMLSLOPath + "/nobody"},
	"POST " + apps.SAMLSLOPath + "/{app}": {by: "apps", ask: "POST " + apps.SAMLSLOPath + "/nobody"},

	// These pages say nothing of anybody: they sign somebody in by calls of the contract.
	apps.SignInPath:    {by: "apps", ask: "GET " + apps.SignInPath},
	apps.SignedOutPath: {by: "apps", ask: "GET " + apps.SignedOutPath},
	apppages.AppsPath:  {by: "apps", ask: "GET " + apppages.AppsPath},
	"/auth/":           {by: "the pages for signing in", ask: "GET /auth/"},
	ui.CodePagePath:    {by: "the pages for signing in", ask: "GET " + ui.CodePagePath},

	hostedStartPath:    {by: "proof", ask: "GET " + hostedStartPath + "google"},
	hostedCallbackPath: {by: "proof", ask: "GET " + hostedCallbackPath + "google"},

	middleware.ConsolePathPrefix: {by: "the console", ask: "GET " + middleware.ConsolePathPrefix},

	"GET " + companyReturnPath:  {by: "connection", ask: "GET /company/acme/return"},
	"POST " + companyReturnPath: {by: "connection", ask: "POST /company/acme/return"},
	middleware.SCIMPathPrefix:   {by: "directory", ask: "GET " + middleware.SCIMPathPrefix + "Users", signIn: true, network: true},

	// Programs and their services call these, and a browser is sent to the pages. A program has no secret: its code, or
	// its token for renewing, is what it shows.
	grant.MetadataPath:       {by: "grant", ask: "GET " + grant.MetadataPath},
	grant.MetadataPath + "/": {by: "grant", ask: "GET " + grant.MetadataPath + "/acme"},
	grant.AuthorizePath:      {by: "grant", ask: "GET " + grant.AuthorizePath, network: true},
	grant.TokenPath:          {by: "grant", ask: "POST " + grant.TokenPath, network: true},
	grant.RevokePath:         {by: "grant", ask: "POST " + grant.RevokePath, network: true},
	grant.RegisterPath:       {by: "grant", ask: "POST " + grant.RegisterPath, network: true},
	grant.DevicePath:         {by: "grant", ask: "POST " + grant.DevicePath, network: true},
	grant.IntrospectPath:     {by: "grant", ask: "POST " + grant.IntrospectPath, signIn: true, network: true},
	grant.AskPage:            {by: "grant", ask: "GET " + grant.AskPage, network: true},
	grant.CodePage:           {by: "grant", ask: "GET " + grant.CodePage, network: true},
}

// routesOn reads the patterns a mux has. It has no method that lists them.
func routesOn(t *testing.T, mux *http.ServeMux) []string {
	t.Helper()
	index := reflect.ValueOf(mux).Elem().FieldByName("index")
	require.True(t, index.IsValid(), "the mux of this version of Go keeps its patterns somewhere else")
	found := map[string]bool{}
	add := func(patterns reflect.Value) {
		for i := range patterns.Len() {
			found[patterns.Index(i).Elem().FieldByName("str").String()] = true
		}
	}
	add(index.FieldByName("multis"))
	for each := index.FieldByName("segments").MapRange(); each.Next(); {
		add(each.Value())
	}
	return slices.Sorted(maps.Keys(found))
}

func TestEveryRouteIsNamed(t *testing.T) {
	t.Parallel()
	s := newStartServer(t, routesEverything(t))
	server := routesServe(t, s, nil)
	assert.Equal(t, slices.Sorted(maps.Keys(routesNamed)), routesOn(t, server.mux))

	for pattern, one := range routesNamed {
		assert.NotEmpty(t, one.by, pattern)
		r := routesRequest(one.ask, "")
		_, serves := server.mux.Handler(r)
		assert.Equal(t, pattern, serves, one.ask)
		_, counted := middleware.MatchPathLimit(server.front.limits, r.URL.Path)
		assert.Equal(t, one.network, counted, "%s is counted by network", one.ask)

		answer := routesAnswer(server, r)
		assert.Equal(t, one.signIn, answer.Code == http.StatusUnauthorized, "%s answers %d", one.ask, answer.Code)
		assert.Less(t, answer.Code, http.StatusInternalServerError, "%s: %s", one.ask, answer.Body)
	}

	err := mount(server.mux, s.h, s.a)
	require.ErrorContains(t, err, "putting a page at its address")
	assert.ErrorContains(t, err, apps.DiscoveryPath, "it names the address two want")
}

func TestPlaced(t *testing.T) {
	t.Parallel()
	require.NoError(t, placed(func() {}))
	cause := errors.New("this address is taken")
	require.ErrorIs(t, placed(func() { panic(cause) }), cause)
	mistake := &runtime.PanicNilError{}
	assert.PanicsWithValue(t, mistake, func() { _ = placed(func() { panic(mistake) }) },
		"a mistake in the code is no address that is taken")
	assert.PanicsWithValue(t, "not an error", func() { _ = placed(func() { panic("not an error") }) })
}

func TestMount(t *testing.T) {
	t.Parallel()

	t.Run("each address, by its method", func(t *testing.T) {
		t.Parallel()
		w := routesEverything(t)
		w.exec(t, wiringDeveloperProject, `
			INSERT INTO project_auth_domains (id, project_id, hostname, is_primary, verified_at_ms, created_at_ms)
			VALUES ('console', @project, 'console.example.com', true, 1, 1)`)
		server := routesServe(t, newStartServer(t, w), nil)
		for _, tc := range []struct {
			ask    string
			status int
			has    string // Something the answer has.
		}{
			{ask: "GET " + apps.DiscoveryPath, status: http.StatusOK, has: `"token_endpoint"`},
			{ask: "POST " + apps.DiscoveryPath, status: http.StatusMethodNotAllowed},
			{ask: "POST " + apps.TokenPath, status: http.StatusBadRequest, has: "grant_type"},
			{ask: "GET " + apps.TokenPath, status: http.StatusMethodNotAllowed},
			{ask: "GET " + apps.UserInfoPath, status: http.StatusUnauthorized},
			{ask: "GET " + apps.SAMLMetaPath, status: http.StatusOK, has: "EntityDescriptor"},
			{ask: "POST " + apps.SAMLMetaPath, status: http.StatusMethodNotAllowed},
			{ask: "POST " + apps.SAMLAnswerPath, status: http.StatusMethodNotAllowed},
			{ask: "GET " + apps.SignInPath, status: http.StatusOK, has: "<html"},
			{ask: "GET " + apps.SignedOutPath, status: http.StatusOK, has: "<html"},
			{ask: "GET " + apppages.AppsPath, status: http.StatusOK, has: "<html"},
			{ask: "POST " + apppages.AppsPath, status: http.StatusMethodNotAllowed},
			{ask: "GET /auth/", status: http.StatusOK, has: "window.serverConfig"},
			{ask: "GET /auth/nothing-of-the-kind", status: http.StatusNotFound},
			{ask: "GET " + hostedStartPath + "google", status: http.StatusBadRequest},
			{ask: "DELETE " + hostedStartPath + "google", status: http.StatusMethodNotAllowed},
			{ask: "GET /company/acme/return", status: http.StatusBadRequest, has: "<html"},
			{ask: "POST /company/acme/return", status: http.StatusBadRequest, has: "<html"},
			{ask: "DELETE /company/acme/return", status: http.StatusMethodNotAllowed},
			{ask: "GET /company/acme/return/more", status: http.StatusNotFound},
			{ask: "GET " + middleware.SCIMPathPrefix + "Users", status: http.StatusUnauthorized},
			{ask: "GET " + grant.MetadataPath, status: http.StatusOK, has: `"introspection_endpoint"`},
			{ask: "POST " + grant.MetadataPath, status: http.StatusMethodNotAllowed},
			{ask: "POST " + grant.IntrospectPath, status: http.StatusUnauthorized},
			{ask: "GET " + middleware.ConsolePathPrefix, status: http.StatusNotFound}, // The console is one project's.
			{ask: "GET http://console.example.com" + middleware.ConsolePathPrefix, status: http.StatusOK, has: "<html"},
			{ask: "GET /", status: http.StatusOK, has: `"status"`}, // It says that the server is up, as /livez does.
			{ask: "GET /nothing-of-the-kind", status: http.StatusNotFound},
			{ask: "POST /identity.v1.IdentityService/NothingOfTheKind", status: http.StatusNotFound},
			// The service that enrolled keys in version 5 went, with all its calls.
			{ask: "POST /identity.v1.NonHumanIdentityKeyService/RegisterNonHumanIdentityKey", status: http.StatusNotFound},
			{ask: "POST /identity.v1.NonHumanIdentityKeyService/ListNonHumanIdentityKeys", status: http.StatusNotFound},
		} {
			answer := routesAsk(server, tc.ask)
			assert.Equal(t, tc.status, answer.Code, "%s: %s", tc.ask, answer.Body)
			assert.Contains(t, answer.Body.String(), tc.has, tc.ask)
			if tc.status == http.StatusMethodNotAllowed && !strings.Contains(tc.ask, hostedStartPath) {
				assert.NotEmpty(t, answer.Header().Get("Allow"), "%s says what it would take", tc.ask)
			}
		}
	})

	t.Run("what is off is not there", func(t *testing.T) {
		t.Parallel()
		w := routesWorld(t)
		server := routesServe(t, newStartServer(t, w), nil)
		for _, ask := range []string{
			"GET " + apps.DiscoveryPath, "GET " + apps.AuthorizePath, "POST " + apps.TokenPath,
			"GET " + apps.UserInfoPath, "GET " + apps.EndSessionPath,
			"GET " + apps.SAMLMetaPath, "GET " + apps.SAMLSSOPath, "POST " + apps.SAMLSLOPath,
			"GET " + middleware.ConsolePathPrefix, "GET " + middleware.SCIMPathPrefix + "Users",
		} {
			assert.Equal(t, http.StatusNotFound, routesAsk(server, ask).Code, ask)
		}
		assert.Equal(t, http.StatusOK, routesAsk(server, "GET /auth/").Code)
		assert.Equal(t, http.StatusOK, routesAsk(server, "GET "+apps.SignedOutPath).Code)
	})

	t.Run("a project that has it off", func(t *testing.T) {
		t.Parallel()
		w := routesEverything(t)
		w.exec(t, wiringDefaultProject,
			`UPDATE projects SET config_json = config_json - 'oidc_provider' WHERE id = @project`)
		server := routesServe(t, newStartServer(t, w), nil)
		for _, ask := range []string{"GET " + apps.DiscoveryPath, "POST " + apps.TokenPath, "GET " + apps.SAMLMetaPath} {
			assert.Equal(t, http.StatusNotFound, routesAsk(server, ask).Code, ask)
		}
	})
}

func TestAround(t *testing.T) {
	t.Parallel()
	// says answers with what a page or a call finds in its context, and by whom it is told that it is asked.
	says := func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "project=%s network=%s user=%s", identity.ProjectOf(r.Context()).ID, //nolint:gosec // G705: a stand-in that tells its test what it heard.
			identity.CallerOf(r.Context()).Network, r.Header.Get(middleware.AuthenticatedUserIDHeader))
	}

	t.Run("the name of the host picks the product", func(t *testing.T) {
		t.Parallel()
		w := routesWorld(t)
		w.exec(t, workDigests, `INSERT INTO project_auth_domains (id, project_id, hostname, is_primary, verified_at_ms, created_at_ms)
			VALUES ('beta', @project, 'sign-in.beta.example', true, 1, 1)`)
		startProject(t, w, "closed", `{}`)
		w.exec(t, "closed", `UPDATE projects SET status = 'suspended' WHERE id = @project`)
		w.exec(t, "closed", `INSERT INTO project_auth_domains (id, project_id, hostname, is_primary, verified_at_ms, created_at_ms)
			VALUES ('closed', @project, 'closed.example', true, 1, 1)`)
		server := routesAround(t, newStartServer(t, w), says)

		assert.Contains(t, routesAsk(server, "GET http://sign-in.beta.example/page").Body.String(), "project=beta ")
		assert.Contains(t, routesAsk(server, "GET http://SIGN-IN.Beta.example:8443/page").Body.String(), "project=beta ")
		assert.Contains(t, routesAsk(server, "GET http://nobody.example/page").Body.String(), "project=default ")
		assert.Contains(t, routesAsk(server, "GET http://closed.example/page").Body.String(), "project=default ",
			"the name of a product that is closed is nobody's")
	})

	t.Run("a product that is closed has no page", func(t *testing.T) {
		t.Parallel()
		w := routesWorld(t)
		w.exec(t, wiringDefaultProject, `UPDATE projects SET status = 'suspended' WHERE id = @project`)
		server := routesAround(t, newStartServer(t, w), says)
		closed := routesAsk(server, "GET /page")
		assert.Equal(t, http.StatusNotFound, closed.Code)
		assert.NotContains(t, closed.Body.String(), "project=")
		assert.Equal(t, http.StatusOK, routesAsk(server, "GET /livez").Code)
		assert.Equal(t, http.StatusOK, routesAsk(server, "GET "+apps.KeysPath).Code, "the keys belong to no product")
	})

	t.Run("who asks, and from where", func(t *testing.T) {
		t.Parallel()
		w := routesWorld(t)
		for name, tc := range map[string]struct{ trusted, network string }{
			"nobody's word is taken":  {network: "192.0.2.1"},
			"the word of a proxy is":  {trusted: "192.0.2.0/24", network: "203.0.113.9"},
			"another proxy is nobody": {trusted: "198.51.100.0/24", network: "192.0.2.1"},
		} {
			w.deps.Config.TrustedProxies = tc.trusted
			server := routesAround(t, newStartServer(t, w), says)
			r := routesRequest("POST "+routesCall+"AnyCall", "")
			r.Header.Set("X-Forwarded-For", "203.0.113.9")
			r.Header.Set(middleware.AuthenticatedUserIDHeader, "alice")
			body := routesAnswer(server, r).Body.String()
			assert.Contains(t, body, "network="+tc.network+" ", name)
			assert.True(t, strings.HasSuffix(body, "user="), "%s: nobody says of themself who they are", name)

			r = routesRequest("POST "+routesCall+"AnyCall", "")
			r.Header.Set("Authorization", "Bearer "+routesToken(t, w))
			assert.True(t, strings.HasSuffix(routesAnswer(server, r).Body.String(), "user=alice"), name)
		}
	})

	t.Run("one network that asks too often", func(t *testing.T) {
		t.Parallel()
		w := routesWorld(t)
		w.deps.Config.RateLimitLoginPerIP, w.deps.Config.RateLimitWindowSeconds = 1, 60
		s := newStartServer(t, w)
		var reached atomic.Int64
		server := routesAround(t, s, func(http.ResponseWriter, *http.Request) { reached.Add(1) })
		const ask = "POST " + routesCall + "PasswordLogin"
		require.Equal(t, http.StatusOK, routesAsk(server, ask).Code)

		over := routesAsk(server, ask)
		assert.Equal(t, http.StatusTooManyRequests, over.Code)
		assert.Equal(t, "60", over.Header().Get("Retry-After"))
		assert.EqualValues(t, 1, reached.Load(), "it gets no further than the count")
		line := s.lines.FilterMessage("rate_limit_exceeded").All()
		require.Len(t, line, 1)
		assert.Equal(t, "login", line[0].ContextMap()["tag"])

		w.clock.Add(time.Minute.Milliseconds())
		assert.Equal(t, http.StatusOK, routesAsk(server, ask).Code, "the window is counted by the clock of the host")
	})

	t.Run("what needs no row reads none", func(t *testing.T) {
		t.Parallel()
		s, read := routesNoRows(t)
		server := routesAround(t, s, says)
		before := read()
		large := strings.Repeat("a", 65<<10)
		for _, tc := range []struct {
			ask, body string
			status    int
		}{
			{ask: "GET /livez", status: http.StatusOK},
			{ask: "POST " + apps.TokenPath, body: "code=" + large, status: http.StatusBadRequest},
			{ask: "GET " + apps.AuthorizePath + "?state=" + large, status: http.StatusBadRequest},
			{ask: "POST " + grant.TokenPath, body: "code=" + large, status: http.StatusRequestEntityTooLarge},
			{ask: "PUT " + grant.TokenPath, status: http.StatusMethodNotAllowed},
		} {
			answer := routesAnswer(server, routesRequest(tc.ask, tc.body))
			ask, _, _ := strings.Cut(tc.ask, "?")
			assert.Equal(t, tc.status, answer.Code, ask)
			assert.Equal(t, before, read(), "%s reads nothing", ask)
		}
	})

	t.Run("the keys and a question of a browser", func(t *testing.T) {
		t.Parallel()
		s, _ := routesNoRows(t, func(d *Deps) { d.Config.AllowedOrigins = "https://app.example.com" })
		server := routesAround(t, s, says)
		keys := routesAsk(server, "GET "+apps.KeysPath)
		assert.Equal(t, http.StatusOK, keys.Code)
		assert.Contains(t, keys.Body.String(), `"keys"`)

		first := routesRequest("OPTIONS "+routesCall+"GetLook", "")
		first.Header.Set("Origin", "https://app.example.com")
		first.Header.Set("Access-Control-Request-Method", http.MethodPost)
		allowed := routesAnswer(server, first)
		assert.Equal(t, http.StatusNoContent, allowed.Code)
		assert.Equal(t, "https://app.example.com", allowed.Header().Get("Access-Control-Allow-Origin"))
	})

	t.Run("a page that breaks", func(t *testing.T) {
		t.Parallel()
		s := newStartServer(t, routesWorld(t))
		server := routesAround(t, s, func(http.ResponseWriter, *http.Request) { panic("a mistake in a page") })
		broken := routesAsk(server, "GET /page")
		assert.Equal(t, http.StatusInternalServerError, broken.Code)
		assert.NotContains(t, broken.Body.String(), "a mistake in a page")
		assert.Equal(t, 1, s.said("http_handler_panic"))
		assert.Equal(t, 1, s.said("request"), "the server goes on, and has the request in its log")
	})

	t.Run("two servers in one registry", func(t *testing.T) {
		t.Parallel()
		s, _ := routesNoRows(t)
		f, err := frontOf(s.deps, s.h)
		require.NoError(t, err)
		_, err = around(http.HandlerFunc(says), s.deps, s.h, s.a, f)
		require.NoError(t, err)
		_, err = around(http.HandlerFunc(says), s.deps, s.h, s.a, f)
		assert.ErrorContains(t, err, "rpc metrics")
	})
}

// routesGrant is what a program is told of its tokens, and what an app that is sent one learns of it.
type routesGrant struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	Active       bool   `json:"active"`
	Sub          string `json:"sub"`
	Error        string `json:"error"`
}

// Whether somebody may still let a program act in a company is asked again at each of these addresses, by the rule of
// the company. That rule hangs on the settings of the project, which have to be there although nobody has signed in.
func TestAGrantInACompanyIsServed(t *testing.T) {
	t.Parallel()
	const (
		resource, verifier = "https://files.example.test", "a-verifier-of-the-test-that-is-long-enough-0123456789"
		returns            = "http://127.0.0.1:31821/callback"
	)
	w := routesWorld(t)
	w.exec(t, wiringDefaultProject, `UPDATE projects SET config_json = config_json || jsonb_build_object('ways',
		coalesce(config_json->'ways', '{}'::jsonb) || '{"programs":{"on":true}}'::jsonb) WHERE id = @project`)
	w.exec(t, wiringDefaultProject, `
		INSERT INTO identifiers (id, project_id, user_id, kind, value, address, domain, use, is_main, state, added_at_ms,
			proved_at_ms)
		VALUES ('bob-mail', @project, 'bob', 'email', 'bob@acme.example', 'bob@acme.example', 'acme.example', 'sign_in', true,
			'active', 1, 1)`)
	w.exec(t, wiringDefaultProject, `
		INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, identifier_id, source, role, status,
			created_at_ms, updated_at_ms)
		VALUES ('bobs-place', @project, 'acme', 'bob', 'bob-mail', 'invited', 'admin', 'active', 1, 1)`)
	w.exec(t, wiringDefaultProject, `INSERT INTO session_proofs (project_id, sid, attempt_id, identifier_id, way, proved_at_ms)
		VALUES (@project, 'bob-here', 'two', 'bob-mail', 'email_code', @now)`)
	s := newStartServer(t, w)
	require.NoError(t, s.begin(t.Context()))
	files, secret, err := s.a.grant.AddService(t.Context(), wiringDefaultProject, resource, &grant.ServiceSettings{
		Name: "Files", Places: identity.PlacesBoth,
		Scopes: []identity.ServiceScope{{Scope: "files:read", Labels: map[string]string{"en": "Read your files"}, ByDefault: true}},
	})
	require.NoError(t, err)
	server := routesServe(t, s, nil)

	// The program registers itself, and sends Bob to the page that asks him.
	registration := routesRequest("POST "+grant.RegisterPath,
		`{"client_name":"Desktop","redirect_uris":["http://127.0.0.1/callback"]}`)
	registration.Header.Set("Content-Type", "application/json")
	registered := routesAnswer(server, registration)
	require.Equal(t, http.StatusCreated, registered.Code, registered.Body.String())
	var program struct {
		ClientID string `json:"client_id"`
	}
	require.NoError(t, json.Unmarshal(registered.Body.Bytes(), &program))
	digest := sha256.Sum256([]byte(verifier))
	sent := routesAsk(server, "GET "+grant.AuthorizePath+"?"+url.Values{
		"response_type": {"code"}, "client_id": {program.ClientID}, "redirect_uri": {returns}, "scope": {"files:read"},
		"resource": {resource}, "state": {"a-state"}, "code_challenge_method": {"S256"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(digest[:])},
	}.Encode())
	require.Equal(t, http.StatusSeeOther, sent.Code, sent.Body.String())
	page, err := url.Parse(sent.Header().Get("Location"))
	require.NoError(t, err)
	require.Equal(t, grant.AskPage, page.Path)

	// Bob says yes with the company open. The page he does it on calls the contract, which is tested on its own.
	var back string
	server.mux.HandleFunc("GET /yes", func(_ http.ResponseWriter, r *http.Request) {
		ctx := identity.WithCaller(r.Context(), identity.Caller{
			UserID: "bob", SID: routesBobs, ProjectID: wiringDefaultProject, Claims: identity.Claims{Tenant: "acme"},
		})
		asking, err := s.a.grant.Look(ctx, page.Query().Get("request_id"), "")
		if !assert.NoError(t, err) {
			return
		}
		back, err = s.a.grant.Answer(ctx, grant.Answer{
			RequestID: asking.RequestID, ExpectedRevision: asking.Revision, Yes: true, TenantID: "acme",
			Scopes: []string{"files:read"},
		})
		assert.NoError(t, err)
	})
	routesAsk(server, "GET /yes")
	returned, err := url.Parse(back)
	require.NoError(t, err)
	require.NotEmpty(t, returned.Query().Get("code"), "the grant was not made")

	post := func(path string, form url.Values, asResource bool) (int, routesGrant) {
		t.Helper()
		r := routesRequest("POST "+path, form.Encode())
		if asResource {
			r.SetBasicAuth(files.ID, secret)
		}
		answer := routesAnswer(server, r)
		var said routesGrant
		require.NoError(t, json.Unmarshal(answer.Body.Bytes(), &said), "%s answers %d: %s", path, answer.Code, answer.Body)
		return answer.Code, said
	}
	learn := func(token string) routesGrant {
		t.Helper()
		status, said := post(grant.IntrospectPath, url.Values{"token": {token}}, true)
		require.Equal(t, http.StatusOK, status)
		return said
	}

	status, first := post(grant.TokenPath, url.Values{
		"grant_type": {"authorization_code"}, "client_id": {program.ClientID}, "code": {returned.Query().Get("code")},
		"redirect_uri": {returns}, "code_verifier": {verifier}, "resource": {resource},
	}, false)
	require.Equal(t, http.StatusOK, status, first.Error)
	require.NotEmpty(t, first.AccessToken)
	told := learn(first.AccessToken)
	assert.True(t, told.Active)
	assert.Equal(t, "bob", told.Sub)

	renew := func(token string) (int, routesGrant) {
		t.Helper()
		return post(grant.TokenPath, url.Values{
			"grant_type": {"refresh_token"}, "client_id": {program.ClientID}, "refresh_token": {token}, "resource": {resource},
		}, false)
	}
	status, second := renew(first.RefreshToken)
	require.Equal(t, http.StatusOK, status, second.Error)
	assert.True(t, learn(second.AccessToken).Active)

	w.exec(t, wiringDefaultProject, `UPDATE tenant_memberships SET status = 'inactive' WHERE project_id = @project AND id = 'bobs-place'`)
	w.clock.Add(11_000) // A service is answered the same for ten seconds.
	assert.False(t, learn(second.AccessToken).Active, "who left the company lets nobody act in it")
	status, third := renew(second.RefreshToken)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_grant", third.Error)
}
