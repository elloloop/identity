package app

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"reflect"
	"runtime"
	"strings"

	"connectrpc.com/connect"
	"go.opentelemetry.io/otel"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/app/ui"
	"github.com/elloloop/identity/internal/apps/apppages"
	"github.com/elloloop/identity/internal/apps/appweb"
	identityconnect "github.com/elloloop/identity/internal/connect"
	"github.com/elloloop/identity/internal/gate"
	"github.com/elloloop/identity/internal/grant/grantpages"
	"github.com/elloloop/identity/internal/grant/grantweb"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/older"
)

// companyReturnPath is where the provider of a company sends people back to.
const companyReturnPath = "/company/{tenant_id}/return"

// front is what stands before a call whichever way it came, over HTTP or over native gRPC. A server makes it once, so
// that both ways check a token alike and count one caller together.
type front struct {
	tokens middleware.Tokens
	// limits are how often one network may ask, by path.
	limits []middleware.PathLimit
	// trusted are the proxies whose word on where a request came from is taken.
	trusted []*net.IPNet
}

func frontOf(deps Deps, h *host) (front, error) {
	tokens, err := tokensOf(deps, h)
	if err != nil {
		return front{}, err
	}
	// A list with one entry that cannot be read is not used in part: every caller behind the proxy that was left out
	// would count as one.
	trusted, err := middleware.ParseTrustedProxies(h.cfg.TrustedProxies)
	if err != nil {
		return front{}, fmt.Errorf("reading GATEWAY_TRUSTED_PROXIES: %w", err)
	}
	return front{tokens: tokens, limits: buildRateLimits(h.cfg), trusted: trusted}, nil
}

// tokensOf is how this server checks a bearer token, over HTTP and over native gRPC alike.
func tokensOf(deps Deps, h *host) (middleware.Tokens, error) {
	tenants, err := tokenTenants(deps, h.log)
	if err != nil {
		return middleware.Tokens{}, err
	}
	return middleware.Tokens{
		Keys:            h.signer,
		Audience:        h.cfg.JWTAudience,
		RequireAudience: h.cfg.JWTRequireAudience,
		Tenants:         tenants,
		Sessions:        h.cache,
	}, nil
}

// edgeOf makes the one place where the gate stands before every handler, for HTTP and for native gRPC. A call of the
// contract that has no rule stops the start, and so does a rule for a call that is not there.
func edgeOf(h *host, a *areas) (*identityconnect.Edge, error) {
	names, err := namesOf(identity.Asks)
	if err != nil {
		return nil, err
	}
	return identityconnect.NewEdge(identityconnect.EdgeDeps{
		Gate: a.gate.Service, Names: names, Projects: a.settings.Service, Offers: a.session.Service, Log: h.log,
	}), nil
}

// namesOf reads the contract against the table of what its calls ask.
func namesOf(asks map[string]identity.Rule) (*gate.Names, error) {
	contract := identitypb.File_identity_v1_identity_proto.Services().ByName("IdentityService")
	names, err := gate.NewNames(contract, asks)
	if err != nil {
		return nil, fmt.Errorf("reading what each call asks: %w", err)
	}
	return names, nil
}

// interceptorsOf are what every call passes on its way to its handler, the outermost first. The outcome and the count
// of older calls stand before the gate, so that a call it refuses is in both.
func interceptorsOf(deps Deps, h *host, edge *identityconnect.Edge) ([]connect.HandlerOption, error) {
	traces := deps.TracerProvider
	if traces == nil {
		traces = otel.GetTracerProvider()
	}
	counter, err := older.NewCounter(h.log, h.metrics, h.meters)
	if err != nil {
		return nil, fmt.Errorf("counting the calls of older apps: %w", err)
	}
	return []connect.HandlerOption{
		connect.WithInterceptors(identityconnect.NewOutcomeInterceptor(traces), counter, edge),
	}, nil
}

// handlerOf makes the one handler of the contract: every area's calls, and the ones that go on as they are.
func handlerOf(h *host, a *areas) (identityv1connect.IdentityServiceHandler, error) {
	// An edge keeps nothing between two calls, so the one that a call for many asks about its rows may be another than the
	// one before the handler.
	rows, err := edgeOf(h, a)
	if err != nil {
		return nil, err
	}
	all := identityconnect.Areas{
		Accounts:     a.account.Service,
		AppPasswords: a.appPassword.Service,
		Apps:         a.apps.Service,
		Looks:        a.words.Service,
		Assurance:    today{h, a},
		Attached:     a.attach.Service,
		Connections:  a.connection.Service,
		Directories:  a.directory.Service,
		Events:       a.event.Service,
		Family:       a.family.Service,
		Gate:         a.gate.Service,
		Members:      a.member.Service,
		Merging:      a.merging.Service,
		Messages:     a.message.Service,
		NonHumans:    a.nonHuman.Service,
		Offers:       a.session.Service,
		Older:        a.older.Service,
		Programs:     a.grant.Service,
		Proofs:       a.proof.Service,
		Sessions:     a.session.Service,
		Settings:     a.settings.Service,
		Tenants:      a.tenant.Service,
		Words:        a.words.Service,
		Rows:         rows,
		Console:      h.kept.console,
		Admin:        h.kept.admin,
	}
	if holes := unserved(all, h.cfg.ConsoleEnabled); len(holes) > 0 {
		return nil, errors.New("nothing serves the handler: " + strings.Join(holes, ", "))
	}
	goOn := identityconnect.NewIdentityHandler(h.kept.auth, h.kept.admin, h.cfg).
		WithProjectConsole(h.kept.console)
	return identityconnect.NewAreasHandler(all, goOn), nil
}

// unserved names the parts a handler would stand without. A server whose console is off has none, and says so itself
// to whoever calls it.
func unserved(all identityconnect.Areas, console bool) []string {
	var holes []string
	parts := reflect.ValueOf(all)
	for i := range parts.NumField() {
		name := parts.Type().Field(i).Name
		if served(parts.Field(i)) || name == "Console" && !console {
			continue
		}
		holes = append(holes, name)
	}
	return holes
}

// mount puts the pages and the addresses that are no call of the contract where people and programs look for them. What
// is turned off for the server has no address at all; what a project has off answers for itself.
func mount(mux *http.ServeMux, h *host, a *areas) error {
	settings := identityconnect.NewProjectApps(h.cfg, h.projects, h.kept.auth)
	pages := apppages.New(pagesAtOwnHost{Settings: settings, cfg: h.cfg}, h.log)
	return placed(func() {
		appweb.New(a.apps.Service, pages, h.log).Mount(mux)
		pages.Mount(mux)
		newHostedPages(h, a).mount(mux)
		// The pages for signing in have the rest of their folder.
		mux.Handle("/auth/", ui.Handler(h.kept.auth))
		mountProjectConsole(mux, h.cfg, h.kept.console, h.kept.auth)

		// A provider may post its answer. That comes from another site and so without a cookie of ours, which is why
		// nothing before this address asks for one.
		returned := atOwnHost(h.cfg, a.connection.ServeReturn)
		mux.HandleFunc("GET "+companyReturnPath, returned)
		mux.HandleFunc("POST "+companyReturnPath, returned)
		if h.cfg.SCIMEnabled {
			mux.Handle(middleware.SCIMPathPrefix, a.directory.Service)
		}

		// The addresses of programs are always there. Whether a project takes any is its own setting, and each answers by it.
		grantweb.New(a.grant.Service, pages, h.log).Mount(mux)
		grantpages.New(pages).Mount(mux)
	})
}

// placed puts addresses on a mux. Two for one address are an error that stops the start with a sentence, where the mux
// itself panics.
func placed(put func()) (err error) {
	defer func() {
		switch taken := recover().(type) {
		case nil:
		case runtime.Error:
			panic(taken)
		case error:
			err = fmt.Errorf("putting a page at its address: %w", taken)
		default:
			panic(taken)
		}
	}()
	put()
	return nil
}

// around puts everything a request passes before the mux around it. It refuses nobody for having no token: the gate
// says that of a call, by the rules of the contract, and each page says it of itself.
func around(mux http.Handler, deps Deps, h *host, a *areas, f front) (http.Handler, error) {
	origins, err := loadAllowedOrigins(h.cfg, h.log)
	if err != nil {
		return nil, err
	}
	defaultProject, err := buildDefaultProject(deps, h.log)
	if err != nil {
		return nil, err
	}
	calls, err := middleware.NewRPCMetricsWithMeter(h.metrics, h.meters)
	if err != nil {
		return nil, fmt.Errorf("rpc metrics: %w", err)
	}

	next := middleware.MetricsMiddleware(calls)(mux)
	next = middleware.CallerMiddleware(f.tokens)(next)
	// From here on a request has a project. The keys, a question of a browser before it asks, and a request over its
	// limit are answered further out, as they need none and so read none.
	next = middleware.CallerNetwork(next)
	next = middleware.RequestProject(a.settings.With, h.log)(next)
	next = middleware.JWKSMiddleware(h.signer)(next)
	next = middleware.RateLimitMiddleware(f.limits, clocked(h.now), h.log)(next)
	next = middleware.ClientIPMiddleware(f.trusted)(next)
	next = middleware.NewProductResolver(h.cfg.DefaultProduct)(next)
	next = middleware.CORSMiddleware(origins)(next)
	next = middleware.NewProjectResolver(defaultProject, h.resolver, h.log)(next)
	// What is too large, or no form at all, is refused before a row is read for it.
	next = grantweb.Bounds(next)
	next = appweb.Bounds(next)
	next = middleware.HealthMiddleware(dbProbe{h.db}, next)
	next = middleware.AnswerHeaders(next)
	next = middleware.RecoverMiddleware(h.log)(next)
	return middleware.RequestTelemetryMiddleware(middleware.RequestTelemetryConfig{
		Logger:          h.log,
		TracerProvider:  deps.TracerProvider,
		TrustedCallers:  h.cfg.TraceTrustedCallerList(),
		TrustAllCallers: h.cfg.TraceTrustAllCallers,
		ResolveCaller:   buildCallerResolver(deps),
	})(next), nil
}
