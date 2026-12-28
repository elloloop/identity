package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/pkg/email"
)

// heldRelay is a relay that keeps a message in hand until it is let go.
type heldRelay struct {
	*workWorld
	once           sync.Once
	begun, release chan struct{}
}

func (r *heldRelay) Send(ctx context.Context, m email.Message) error {
	r.once.Do(func() { close(r.begun) })
	<-r.release
	return r.workWorld.Send(ctx, m)
}

func TestStopWaitsForWhatRuns(t *testing.T) {
	t.Parallel()

	t.Run("an errand, and a context that ends first", func(t *testing.T) {
		t.Parallel()
		built, err := New(t.Context(), newWorkWorld(t).deps)
		require.NoError(t, err)
		release, done := make(chan struct{}), make(chan struct{})
		require.True(t, built.clock.errands.Later(t.Context(), func(context.Context) {
			defer close(done)
			<-release
		}))

		ended, end := context.WithCancel(t.Context())
		end()
		require.ErrorContains(t, built.Stop(ended), "errands")

		close(release)
		require.NoError(t, built.Stop(t.Context()))
		select {
		case <-done:
		default:
			t.Error("Stop returned before the errand was over")
		}
	})

	t.Run("a message", func(t *testing.T) {
		t.Parallel()
		w := routesWorld(t)
		relay := &heldRelay{workWorld: w, begun: make(chan struct{}), release: make(chan struct{})}
		w.deps.EmailTransport = relay
		a, clock := w.server(t, &workSaid{})
		w.makeDue(t, a)
		clock.start()
		<-relay.begun

		stopped := make(chan error, 1)
		go func() { stopped <- (&Built{clock: clock}).Stop(context.WithoutCancel(t.Context())) }()
		select {
		case err := <-stopped:
			t.Fatalf("Stop returned while a message was being sent: %v", err)
		case <-time.After(200 * time.Millisecond):
		}
		close(relay.release)
		require.NoError(t, <-stopped)
		_, mailed := w.came()
		assert.NotEmpty(t, mailed)
	})
}

func TestAnEventSurvivesAStop(t *testing.T) {
	t.Parallel()
	w := routesWorld(t)
	first, stopped := w.server(t, &workSaid{})
	w.makeDue(t, first)
	require.NoError(t, stopped.halt(t.Context()))
	heard, _ := w.came()
	require.Zero(t, heard["event joined"], "nothing sent it before the server stopped")

	_, next := w.server(t, &workSaid{})
	for {
		done, err := next.all(t.Context())
		require.NoError(t, err)
		if done == 0 {
			break
		}
	}
	require.NoError(t, next.halt(t.Context()))
	heard, _ = w.came()
	assert.Equal(t, 1, heard["event joined"])
}

func TestDrainSendsWhatWaits(t *testing.T) {
	t.Parallel()
	// waiting is a server with two events that nobody sent yet.
	waiting := func(t *testing.T) (*workWorld, *Built) {
		t.Helper()
		w := routesWorld(t)
		a, _ := w.server(t, &workSaid{})
		w.makeDue(t, a)
		def, err := a.settings.With(t.Context(), wiringDefaultProject)
		require.NoError(t, err)
		require.NoError(t, w.db.InTx(def, func(ctx context.Context) error {
			return a.event.Write(ctx, identity.Event{
				ID: "joined-too", Type: "member.joined", TenantID: "acme", UserID: "bob", Role: "member",
			})
		}))
		return w, &Built{drain: a.event.Drain}
	}

	t.Run("two events, and then none", func(t *testing.T) {
		t.Parallel()
		w, built := waiting(t)
		for range 2 {
			left, err := built.DrainEvents(t.Context())
			require.NoError(t, err)
			assert.Zero(t, left)
		}
		heard, _ := w.came()
		assert.Equal(t, 1, heard["event joined"])
		assert.Equal(t, 1, heard["event joined-too"])
	})

	t.Run("a listener that is down", func(t *testing.T) {
		t.Parallel()
		w, built := waiting(t)
		w.outside.Close()
		left, err := built.DrainEvents(t.Context())
		require.NoError(t, err)
		assert.Equal(t, 2, left)
	})
}

func TestARefusalOfTheGateIsCounted(t *testing.T) {
	t.Parallel()
	w := routesWorld(t)
	token := "Bearer " + routesToken(t, w)
	for _, tc := range []struct {
		name, authorization, code string
		calls                     identityv1connect.IdentityServiceHandler
	}{
		{"refused by the gate", "", "unauthenticated", &routesCalls{}},
		{"refused by a handler", token, "unimplemented", identityv1connect.UnimplementedIdentityServiceHandler{}},
		{"passed", token, "ok", &routesCalls{}},
	} {
		s := newStartServer(t, w)
		server := routesServe(t, s, tc.calls)
		r := routesRequest("POST "+routesCall+"ListLinkedIdentities", "")
		r.Header.Set("Authorization", tc.authorization)
		routesAnswer(server, r)

		lines := s.lines.FilterMessage("request").All()
		require.NotEmpty(t, lines, tc.name)
		assert.Equal(t, tc.code, lines[len(lines)-1].ContextMap()["result_code"], tc.name)
		assert.InDelta(t, 1, routesCounted(t, s, "ListLinkedIdentities"), 0, tc.name)
	}
}

func TestTheOrderOfTheChain(t *testing.T) {
	t.Parallel()

	t.Run("what is too large is refused before a row is read", func(t *testing.T) {
		t.Parallel()
		s, read := routesNoRows(t)
		server := routesServe(t, s, identityv1connect.UnimplementedIdentityServiceHandler{})
		before := read()
		answered := routesAnswer(server, routesRequest("POST /oauth/token", "code="+strings.Repeat("a", 4<<20)))
		assert.GreaterOrEqual(t, answered.Code, http.StatusBadRequest)
		assert.Less(t, answered.Code, http.StatusInternalServerError)
		assert.Equal(t, before, read())
	})

	t.Run("the project is known before the limits", func(t *testing.T) {
		t.Parallel()
		var names *routesNames
		s, _ := routesNoRows(t, func(d *Deps) {
			d.Config.RateLimitLoginPerIP, d.Config.RateLimitWindowSeconds = 1, 60
			names, _ = d.ProjectResolver.(*routesNames)
		})
		require.NotNil(t, names)
		server := routesAround(t, s, func(http.ResponseWriter, *http.Request) {})
		const ask = routesCall + "PasswordLogin"
		require.NotEqual(t, http.StatusTooManyRequests, routesAsk(server, "POST http://one.example"+ask).Code)
		before := names.asked.Load()
		assert.Equal(t, http.StatusTooManyRequests, routesAsk(server, "POST http://two.example"+ask).Code)
		assert.Greater(t, names.asked.Load(), before, "whose limit it is was asked first")
	})
}

func TestTheTraceHeaderNeedsACredential(t *testing.T) {
	t.Parallel()
	const secret = "an admin secret of the test"
	w := routesWorld(t)
	w.deps.Config.AdminAPISecret = secret
	s := newStartServer(t, w)
	resolve := buildCallerResolver(s.deps)
	call := func(presented string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, routesCall+"ListLinkedIdentities", strings.NewReader("{}"))
		r.Header.Set("Content-Type", "application/json")
		if presented != "" {
			r.Header.Set(middleware.AdminAPISecretHeader, presented)
		}
		return r
	}

	with, _, _ := resolve(call(secret))
	assert.Equal(t, "admin", with)
	without, ids, keys := resolve(call(""))
	assert.Empty(t, without)
	assert.Empty(t, ids)
	assert.Empty(t, keys)
	wrong, _, _ := resolve(call("another secret"))
	assert.Empty(t, wrong)

	server := routesServe(t, s, &routesCalls{})
	assert.Equal(t, http.StatusUnauthorized, routesAnswer(server, call(secret)).Code,
		"a caller that is trusted with a trace is still nobody")
}

func TestEveryCallIsServed(t *testing.T) {
	t.Parallel()
	w := routesEverything(t)
	server := routesServe(t, newStartServer(t, w), nil)
	token := "Bearer " + routesToken(t, w)

	contract := reflect.TypeFor[identityv1connect.IdentityServiceHandler]()
	for i := range contract.NumMethod() {
		call := contract.Method(i).Name
		r := routesRequest("POST "+routesCall+call, "")
		r.Header.Set("Authorization", token)
		answered := routesAnswer(server, r)
		assert.NotContains(t, answered.Body.String(), "is not implemented", call)
		// An address nobody serves answers 404 in plain words; a call that finds nothing says so as a refusal.
		if answered.Code == http.StatusNotFound {
			assert.Contains(t, answered.Body.String(), `"code":"not_found"`, call)
		}
	}
}
