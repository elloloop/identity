package grant

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// registerBody is what a program on somebody's computer sends to register itself.
const registerBody = `{"client_name": "Notes", "redirect_uris": ["http://127.0.0.1/callback"], "token_endpoint_auth_method": "none"}`

// knownLimit lets each key through so many times in a minute, and keeps the keys it was asked for.
type knownLimit struct {
	most int

	mu    sync.Mutex
	since map[string]time.Time
	n     map[string]int
}

func newKnownLimit(most int) *knownLimit {
	return &knownLimit{most: most, since: map[string]time.Time{}, n: map[string]int{}}
}

func (l *knownLimit) Allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if since, ok := l.since[key]; !ok || now.Sub(since) >= time.Minute {
		l.since[key], l.n[key] = now, 0
	}
	l.n[key]++
	return l.n[key] <= l.most
}

// registerRows is how many programs of the project registered themselves.
func registerRows(ctx context.Context, t *testing.T, b *bench) string {
	t.Helper()
	return b.text(ctx, t, `SELECT count(*)::text FROM programs WHERE project_id = $1 AND known_by = 'registration'`,
		identity.ProjectOf(ctx).ID)
}

func TestRegister(t *testing.T) {
	t.Parallel()
	t.Run("a good one, read back", func(t *testing.T) {
		t.Parallel()
		b, ctx := newBench(t)
		made, err := b.Register(ctx, []byte(registerBody), "2001:db8:1:2:3::4")
		require.NoError(t, err)
		assert.True(t, strings.HasPrefix(made.ClientID, identity.RegisteredProgramPrefix))
		assert.Equal(t, Registered{ClientID: made.ClientID, Name: "Notes", RedirectURIs: []string{benchHere}, AtMs: benchAt}, made)

		p, err := b.program(ctx, made.ClientID)
		require.NoError(t, err)
		require.NotNil(t, p)
		assert.Equal(t, known{
			ClientID: made.ClientID, KnownBy: identity.ProgramByRegistration, Name: "Notes", RedirectURIs: []string{benchHere},
			AuthMethod: AuthNone,
		}, *p)
		row, err := b.d.Programs.Get(ctx, made.ClientID)
		require.NoError(t, err)
		assert.Equal(t, "2001:db8:1:2::/64", row.FirstSeenFrom, "a household is one network")

		lines := b.logs.FilterMessage("program_registered").All()
		require.Len(t, lines, 1)
		assert.Equal(t, made.ClientID, lines[0].ContextMap()["client_id"])
	})
	t.Run("off", func(t *testing.T) {
		t.Parallel()
		b, ctx := newBench(t)
		for name, change := range map[string]func(ways *identity.ProjectWays){
			"programs": func(ways *identity.ProjectWays) { ways.Programs.On = false },
			"this way": func(ways *identity.ProjectWays) {
				ways.Programs.KnownBy = []string{identity.ProgramByAddress, identity.ProgramByApp}
			},
		} {
			_, err := b.Register(b.ways(ctx, change), []byte(registerBody), benchNetwork)
			refused := benchRefused(t, err, connect.CodePermissionDenied, refusal.ProgramRegistrationOff)
			assert.NotEmpty(t, refused.Say, name)
		}
		assert.Equal(t, "0", registerRows(ctx, t, b))
	})
	t.Run("what is no registration, and what has no address to answer to", func(t *testing.T) {
		t.Parallel()
		b, ctx := newBench(t)
		_, err := b.Register(ctx, []byte(`["Notes"]`), benchNetwork)
		benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramRegistrationInvalid)
		_, err = b.Register(ctx, []byte(`{"client_name": "Notes", "redirect_uris": ["http://evil.example.com/callback"]}`), benchNetwork)
		refused := benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramRedirectInvalid)
		assert.NotContains(t, refused.Say, "evil", "what a stranger sent is repeated to nobody")
		assert.Equal(t, "0", registerRows(ctx, t, b))
	})
	t.Run("the most from one network, and another one goes on", func(t *testing.T) {
		t.Parallel()
		b, ctx := newBench(t)
		ctx = b.ways(ctx, func(ways *identity.ProjectWays) { ways.Programs.RegistrationsAnHour = 2 })
		for range 2 {
			_, err := b.Register(ctx, []byte(registerBody), benchNetwork)
			require.NoError(t, err)
		}
		_, err := b.Register(ctx, []byte(registerBody), benchNetwork)
		registerWaits(t, err)
		_, err = b.Register(ctx, []byte(registerBody), "192.0.2.8")
		require.NoError(t, err)
		assert.Equal(t, "3", registerRows(ctx, t, b))
		b.clock.Add(registeringMs + 1)
		_, err = b.Register(ctx, []byte(registerBody), benchNetwork)
		require.NoError(t, err, "an hour later there is room again")
	})
	t.Run("the most unused ones of the project", func(t *testing.T) {
		t.Parallel()
		b, ctx := newBench(t)
		b.d.Limits.Unused = 1
		_, err := b.Register(ctx, []byte(registerBody), benchNetwork)
		require.NoError(t, err)
		_, err = b.Register(ctx, []byte(registerBody), "192.0.2.8")
		registerWaits(t, err)
		_, err = b.Register(knownOther(ctx, t, b), []byte(registerBody), benchNetwork)
		require.NoError(t, err, "another project has its own")
	})
	t.Run("a network that asks too often", func(t *testing.T) {
		t.Parallel()
		b, ctx := newBench(t)
		b.d.Network = newKnownLimit(1)
		_, err := b.Register(ctx, []byte(registerBody), benchNetwork)
		require.NoError(t, err)
		_, err = b.Register(ctx, []byte(registerBody), benchNetwork)
		benchRefused(t, err, connect.CodeResourceExhausted, refusal.ProgramsAskTooOften)
		_, err = b.Register(knownOther(ctx, t, b), []byte(registerBody), benchNetwork)
		require.NoError(t, err, "what is asked of one project shuts no other")
	})
	t.Run("web addresses are kept, as only the answer decides about them", func(t *testing.T) {
		t.Parallel()
		b, ctx := newBench(t)
		made, err := b.Register(ctx,
			[]byte(`{"client_name": "Notes", "redirect_uris": ["https://notes.example.com/callback", "http://127.0.0.1/callback"]}`), benchNetwork)
		require.NoError(t, err)
		assert.Equal(t, []string{"https://notes.example.com/callback", benchHere}, made.RedirectURIs)
	})
	t.Run("two that send the same are two programs", func(t *testing.T) {
		t.Parallel()
		b, ctx := newBench(t)
		one, err := b.Register(ctx, []byte(registerBody), benchNetwork)
		require.NoError(t, err)
		two, err := b.Register(ctx, []byte(registerBody), benchNetwork)
		require.NoError(t, err)
		assert.NotEqual(t, one.ClientID, two.ClientID)
	})
}

// registerWaits fails the test unless err says that there are too many programs, and when to come again.
func registerWaits(t *testing.T, err error) {
	t.Helper()
	refused := benchRefused(t, err, connect.CodeResourceExhausted, refusal.ProgramRegistrationsTooMany)
	wait, ok := refused.Detail.(*errdetails.RetryInfo)
	require.True(t, ok, "it says when to try again")
	assert.Equal(t, time.Hour, wait.GetRetryDelay().AsDuration())
}

func TestLimitKey(t *testing.T) {
	t.Parallel()
	ctx := identity.WithProject(t.Context(), identity.Project{ID: "acme"})
	assert.Equal(t, "acme\x00wrong\x00app\x00192.0.2.7", limitKey(ctx, "wrong", "app", "192.0.2.7"))
	assert.NotEqual(t, limitKey(ctx, "a", "bc"), limitKey(ctx, "ab", "c"))
	assert.NotEqual(t, limitKey(ctx, "a"), limitKey(identity.WithProject(t.Context(), identity.Project{ID: "beta"}), "a"))
}
