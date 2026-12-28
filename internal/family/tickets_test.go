package family

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

// ageClaims reads what a ticket says without checking who signed it, as anybody who holds it can.
func ageClaims(t *testing.T, ticket string) map[string]any {
	t.Helper()
	parts := strings.Split(ticket, ".")
	require.Len(t, parts, 3)
	written, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	claims := map[string]any{}
	require.NoError(t, json.Unmarshal(written, &claims))
	return claims
}

func TestSignedTicketsMint(t *testing.T) {
	t.Parallel()
	in := func(project string) context.Context {
		return identity.WithProject(t.Context(), identity.Project{ID: project})
	}
	always := []string{"sub", "email", "name", "role", "tenant", "avatar_url", "iat", "exp", "project", "purpose"}
	for name, c := range map[string]struct {
		tickets  SignedTickets
		project  string
		carried  json.RawMessage
		further  []string
		audience any
	}{
		"with something carried": {
			tickets: ageTickets(ageSigner(t), zap.NewNop()), project: "acme", carried: json.RawMessage(`{"a":1}`),
			further: []string{"aud", "iss", "carried"}, audience: []any{"app", "acme"},
		},
		"with nothing carried": {
			tickets: ageTickets(ageSigner(t), zap.NewNop()), project: "acme",
			further: []string{"aud", "iss"}, audience: []any{"app", "acme"},
		},
		"a server that says no audience and no issuer": {
			tickets: SignedTickets{Signer: ageSigner(t), Tenant: "default", Log: zap.NewNop()}, project: "acme",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			before := time.Now().Unix()
			ticket, err := c.tickets.Mint(in(c.project), ticketDateOfBirth, "user-1", c.carried, 10*time.Minute)
			require.NoError(t, err)
			claims := ageClaims(t, ticket)
			assert.ElementsMatch(t, append(slices.Clone(always), c.further...), slices.Collect(maps.Keys(claims)))
			assert.Equal(t, "user-1", claims["sub"])
			assert.Equal(t, ticketDateOfBirth, claims["purpose"])
			assert.Equal(t, "acme", claims["project"])
			assert.Equal(t, "default", claims["tenant"])
			assert.Equal(t, c.audience, claims["aud"])
			for _, personal := range []string{"email", "name", "role", "avatar_url"} {
				assert.Empty(t, claims[personal], personal)
			}
			issued, expires := claims["iat"].(float64), claims["exp"].(float64)
			assert.GreaterOrEqual(t, int64(issued), before)
			assert.InDelta(t, 600, expires-issued, 0)
			if c.carried != nil {
				assert.Equal(t, map[string]any{"a": 1.0}, claims["carried"])
			}
		})
	}

	t.Run("who it is for", func(t *testing.T) {
		t.Parallel()
		for name, c := range map[string]struct {
			audience   string
			project    bool
			want       []string
			ofProjects string
		}{
			"the app":     {audience: "app", want: []string{"app"}, ofProjects: "acme"},
			"the project": {project: true, want: []string{"acme"}, ofProjects: "acme"},
			"both":        {audience: "app", project: true, want: []string{"app", "acme"}, ofProjects: "acme"},
			"a project named as the app is said once": {audience: "app", project: true, want: []string{"app"}, ofProjects: "app"},
			"nobody in particular":                    {ofProjects: "acme"},
		} {
			key := &ageKey{Signer: ageSigner(t)}
			tickets := SignedTickets{Signer: key, Audience: c.audience, ProjectAudience: c.project, Log: zap.NewNop()}
			_, err := tickets.Mint(in(c.ofProjects), ticketEnrolment, "user-1", nil, time.Hour)
			require.NoError(t, err, name)
			require.Len(t, key.signed, 1, name)
			assert.Equal(t, c.want, key.signed[0].Audience, name)
		}
	})

	t.Run("what stands for nobody is not signed", func(t *testing.T) {
		t.Parallel()
		for name, c := range map[string]struct {
			project, purpose, user string
			carried                json.RawMessage
			want                   error
		}{
			"no purpose":         {"acme", "", "user-1", nil, errTicketOfNobody},
			"no account":         {"acme", ticketDateOfBirth, "", nil, errTicketOfNobody},
			"no project":         {"", ticketDateOfBirth, "user-1", nil, errTicketOfNobody},
			"carries no JSON":    {"acme", ticketDateOfBirth, "user-1", json.RawMessage(`{"a":`), errTicketCarries},
			"carries empty text": {"acme", ticketDateOfBirth, "user-1", json.RawMessage(``), errTicketCarries},
		} {
			key := &ageKey{Signer: ageSigner(t)}
			ticket, err := ageTickets(key, zap.NewNop()).Mint(in(c.project), c.purpose, c.user, c.carried, time.Hour)
			require.ErrorIs(t, err, c.want, name)
			assert.Empty(t, ticket, name)
			assert.Empty(t, key.signed, name)
		}
	})

	t.Run("the key cannot be reached", func(t *testing.T) {
		t.Parallel()
		ticket, err := ageTickets(&ageKey{Signer: ageSigner(t), fault: errAge}, zap.NewNop()).
			Mint(in("acme"), ticketDateOfBirth, "user-1", json.RawMessage(`{"proved":"something"}`), time.Hour)
		require.ErrorIs(t, err, errAge)
		assert.Empty(t, ticket)
		for _, inside := range []string{"user-1", "proved", "something", "eyJ"} {
			assert.NotContains(t, err.Error(), inside)
		}
	})
}

func TestSignedTicketsRead(t *testing.T) {
	t.Parallel()
	ctx := identity.WithProject(t.Context(), identity.Project{ID: "acme"})
	beta := identity.WithProject(t.Context(), identity.Project{ID: "beta"})
	carried := json.RawMessage(`{"at_ms":1800014400123,"ids":["a","b"]}`)
	minted := func(t *testing.T, tickets SignedTickets, purpose string, lasts time.Duration) string {
		t.Helper()
		ticket, err := tickets.Mint(ctx, purpose, "user-1", carried, lasts)
		require.NoError(t, err)
		return ticket
	}
	ours := ageTickets(ageSigner(t), zap.NewNop())
	good := minted(t, ours, ticketDateOfBirth, time.Hour)

	t.Run("a good one", func(t *testing.T) {
		t.Parallel()
		userID, got, ok, err := ours.Read(ctx, ticketDateOfBirth, good)
		require.NoError(t, err)
		require.True(t, ok)
		assert.Equal(t, "user-1", userID)
		assert.Equal(t, string(carried), string(got), "to the last digit")
	})
	t.Run("one that carries nothing", func(t *testing.T) {
		t.Parallel()
		ticket, err := ours.Mint(ctx, ticketEnrolment, "user-1", nil, time.Hour)
		require.NoError(t, err)
		userID, got, ok, err := ours.Read(ctx, ticketEnrolment, ticket)
		require.NoError(t, err)
		require.True(t, ok)
		assert.Equal(t, "user-1", userID)
		assert.Empty(t, got)
	})
	t.Run("one signed with a key that was replaced and still verifies", func(t *testing.T) {
		t.Parallel()
		signer := jwttest.NewSigner(t, "old")
		tickets := ageTickets(signer, zap.NewNop())
		ticket := minted(t, tickets, ticketDateOfBirth, time.Hour)
		signer.AddKey(t, "new")
		signer.SetActive("new")
		_, _, ok, err := tickets.Read(ctx, ticketDateOfBirth, ticket)
		require.NoError(t, err)
		assert.True(t, ok)

		signer.DropKey("old")
		_, _, ok, err = tickets.Read(ctx, ticketDateOfBirth, ticket)
		require.NoError(t, err)
		assert.False(t, ok, "and one whose key is gone")
	})

	access, err := ageSigner(t).SignAccessToken(ctx, jwt.Claims{
		Sub: "user-1", Tenant: "default", Project: "acme", Audience: []string{"app"}, SID: "session-1",
	}, time.Hour)
	require.NoError(t, err)
	elsewhere, otherTenant := ours, ours
	elsewhere.Audience, otherTenant.Tenant = "another app", "another"
	for name, c := range map[string]struct {
		in      context.Context
		purpose string
		ticket  string
		why     string
	}{
		"for another purpose":        {ctx, ticketEnrolment, good, "invalid"},
		"an access token":            {ctx, ticketDateOfBirth, access, "invalid"},
		"of another project":         {beta, ticketDateOfBirth, good, "other_project"},
		"too old":                    {ctx, ticketDateOfBirth, minted(t, ours, ticketDateOfBirth, -time.Minute), "expired"},
		"for another app":            {ctx, ticketDateOfBirth, minted(t, elsewhere, ticketDateOfBirth, time.Hour), "other_audience"},
		"of another server's tenant": {ctx, ticketDateOfBirth, minted(t, otherTenant, ticketDateOfBirth, time.Hour), "invalid"},
		"signed with a key we do not know": {
			ctx, ticketDateOfBirth, minted(t, ageTickets(jwttest.NewSigner(t, "theirs"), zap.NewNop()), ticketDateOfBirth, time.Hour), "invalid",
		},
		"signed with another key under the name of ours": {
			ctx, ticketDateOfBirth, minted(t, ageTickets(jwttest.NewSigner(t, "age"), zap.NewNop()), ticketDateOfBirth, time.Hour), "invalid",
		},
		"cut short":           {ctx, ticketDateOfBirth, good[:len(good)-8], "invalid"},
		"without a signature": {ctx, ticketDateOfBirth, good[:strings.LastIndex(good, ".")+1], "invalid"},
		"empty":               {ctx, ticketDateOfBirth, "", "invalid"},
		"no token at all":     {ctx, ticketDateOfBirth, "alice@acme.example", "invalid"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			core, logs := observer.New(zapcore.DebugLevel)
			tickets := ageTickets(ageSigner(t), zap.New(core))
			userID, got, ok, err := tickets.Read(c.in, c.purpose, c.ticket)
			require.NoError(t, err)
			assert.False(t, ok)
			assert.Empty(t, userID)
			assert.Empty(t, got)
			require.Equal(t, 1, logs.Len())
			line := logs.All()[0]
			assert.Equal(t, "ticket_refused", line.Message)
			assert.Equal(t, zapcore.DebugLevel, line.Level)
			assert.Equal(t, map[string]any{"purpose": c.purpose, "reason": c.why}, line.ContextMap(), "and nothing of the ticket")
		})
	}

	t.Run("a call that says no purpose or has no project is a fault", func(t *testing.T) {
		t.Parallel()
		_, _, ok, err := ours.Read(ctx, "", good)
		require.ErrorIs(t, err, errTicketOfNobody)
		assert.False(t, ok)
		_, _, ok, err = ours.Read(identity.WithProject(ctx, identity.Project{}), ticketDateOfBirth, good)
		require.ErrorIs(t, err, errTicketOfNobody)
		assert.False(t, ok)
	})
}

func FuzzSignedTicketsRead(f *testing.F) {
	ctx := identity.WithProject(context.Background(), identity.Project{ID: "acme"})
	tickets := ageTickets(ageSigner(f), zap.NewNop())
	other, err := tickets.Mint(ctx, ticketEnrolment, "user-1", json.RawMessage(`{"a":1}`), time.Hour)
	if err != nil {
		f.Fatal(err)
	}
	for _, seed := range []string{"", ".", "..", "a.b.c", "eyJhbGciOiJub25lIn0.e30.", other, other[:len(other)/2], other + "."} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, ticket string) {
		userID, carried, ok, err := tickets.Read(ctx, ticketDateOfBirth, ticket)
		if err != nil || ok || userID != "" || carried != nil {
			t.Fatalf("a text nobody signed for this gave %q, %q, %v, %v", userID, carried, ok, err)
		}
	})
}
