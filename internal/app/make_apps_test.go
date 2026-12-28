package app

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

func TestMakeApps(t *testing.T) {
	t.Parallel()

	t.Run("made", func(t *testing.T) {
		t.Parallel()
		h, _ := areasMade(t)
		areasMakes(t, h, &areas{}, "apps", makeApps)
	})

	t.Run("an app is told at its address, and none inside the network is", func(t *testing.T) {
		t.Parallel()
		words := make(chan string, 2)
		app := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			words <- r.PostFormValue("logout_token")
		}))
		t.Cleanup(app.Close)
		core, logged := observer.New(zapcore.WarnLevel)
		w := newAreasWorld(t, map[string]string{"acme": `{}`}, areasReaches(app), func(deps *Deps) {
			deps.Logger = zap.New(core)
		})
		_, err := w.db.Exec(identity.WithProject(t.Context(), identity.Project{ID: "acme"}), `
			INSERT INTO project_auth_domains (id, project_id, hostname, is_primary, verified_at_ms, created_at_ms)
			VALUES ('own', 'acme', 'id.acme.example', true, 1, 1)`)
		require.NoError(t, err)
		ctx, now := w.in(t, "acme"), w.clock.Load()
		sessions := store.NewAppSessions(w.db)
		ended := func(id, clientID, address string) {
			require.NoError(t, sessions.Insert(ctx, store.AppSessionRow{
				AppSession: identity.AppSession{
					ID: id, ProjectID: "acme", ClientID: clientID, UserID: "alice", SID: "alices-session",
					BeganAtMs: now - 60_000, ExpiresAtMs: now + 60_000, EndedAtMs: now - 1000, EndedWhy: apps.EndedSignedOut,
					NextTellAtMs: now - 1000,
				},
				Tell: &store.AppTelling{Kind: apps.KindOIDC, URL: address},
			}))
		}
		ended("outside", "app-outside", areasAt(t, app, "/signed-out"))
		ended("inside", "app-inside", "https://inside.example.com/signed-out")

		told, err := w.apps.Tell(ctx)
		require.NoError(t, err)
		assert.Equal(t, 1, told, "%v", logged.All())

		outside, err := sessions.Get(ctx, "outside", "app-outside")
		require.NoError(t, err)
		require.NotNil(t, outside)
		assert.Equal(t, now, outside.ToldAtMs)
		assert.Zero(t, outside.NextTellAtMs)
		require.Len(t, words, 1)
		parts := strings.Split(<-words, ".")
		require.Len(t, parts, 3)
		read, err := base64.RawURLEncoding.DecodeString(parts[1])
		require.NoError(t, err)
		var says struct {
			Issuer  string   `json:"iss"`
			App     []string `json:"aud"`
			Person  string   `json:"sub"`
			Session string   `json:"sid"`
			AtS     int64    `json:"iat"`
		}
		require.NoError(t, json.Unmarshal(read, &says))
		assert.Equal(t, "https://id.acme.example"+apps.IssuerPath, says.Issuer)
		assert.Equal(t, []string{"app-outside"}, says.App)
		assert.Equal(t, "alice", says.Person)
		assert.Equal(t, "outside", says.Session)
		assert.Equal(t, now/1000, says.AtS)

		inside, err := sessions.Get(ctx, "inside", "app-inside")
		require.NoError(t, err)
		require.NotNil(t, inside)
		assert.Zero(t, inside.ToldAtMs)
		assert.Greater(t, inside.NextTellAtMs, now, "it is tried again")
		warned := logged.FilterMessage("app not told").All()
		require.Len(t, warned, 1)
		assert.Equal(t, "its address is not one to call", warned[0].ContextMap()["error"])
		assert.Equal(t, "app-inside", warned[0].ContextMap()["client_id"])
	})

	t.Run("the twenty-first wrong secret in a minute is refused", func(t *testing.T) {
		t.Parallel()
		clock := &atomic.Int64{}
		clock.Store(hostTime.UnixMilli())
		_, a := areasMade(t, func(deps *Deps) {
			deps.Clock = func() time.Time { return time.UnixMilli(clock.Load()) }
		})
		tries := func(network string) error {
			ctx := identity.WithCaller(servedIn(t, "acme"), identity.Caller{Network: network})
			right, err := a.apps.AppClient(ctx, "no app", "a guess")
			assert.False(t, right)
			return err
		}
		for range 20 {
			require.NoError(t, tries("192.0.2.1"))
		}
		peopleRefused(t, tries("192.0.2.1"), connect.CodeResourceExhausted, refusal.AppSecretTries)
		require.NoError(t, tries("192.0.2.2"), "another network has its own")
		clock.Add(time.Minute.Milliseconds())
		require.NoError(t, tries("192.0.2.1"), "a minute later")
	})
}
