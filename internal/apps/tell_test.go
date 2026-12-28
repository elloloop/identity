package apps

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	jwtoken "github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/netguard"
)

// errTelling is what a part that a test breaks fails with.
var errTelling = errors.New("the test broke this")

// newTellingBench is the bench with a client that reaches this machine, where the apps of these tests are.
func newTellingBench(t *testing.T, change ...func(*pgxpool.Config)) *ownersBench {
	t.Helper()
	b := newOwnersBench(t, change...)
	b.d.HTTP = tellingClient(t, "127.0.0.0/8", "::1/128")
	return b
}

// tellingClient is the client of the host, which reaches these networks of its own as well.
func tellingClient(t *testing.T, own ...string) *http.Client {
	t.Helper()
	allowed := make([]netip.Prefix, len(own))
	for i, network := range own {
		allowed[i] = netip.MustParsePrefix(network)
	}
	client := netguard.NewPolicy(allowed, nil).NewHTTPClient(time.Minute)
	t.Cleanup(client.CloseIdleConnections)
	return client
}

// tellingApp is an app on this machine that is told. It keeps each word it hears, taken or not.
type tellingApp struct {
	url   string
	mu    sync.Mutex
	words []string
}

// newTellingApp starts an app that answers as answer says. n is the number of the word, from 1.
func newTellingApp(t *testing.T, answer func(w http.ResponseWriter, r *http.Request, n int)) *tellingApp {
	t.Helper()
	a := &tellingApp{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer(w, r, a.hears(r.PostFormValue("logout_token")))
	}))
	t.Cleanup(server.Close)
	a.url = server.URL
	return a
}

func (a *tellingApp) hears(word string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.words = append(a.words, word)
	return len(a.words)
}

// heard returns the words an app heard until now.
func (a *tellingApp) heard() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string{}, a.words...)
}

// tellingTakes takes every word, and tellingFails none.
func tellingTakes(w http.ResponseWriter, _ *http.Request, _ int) { w.WriteHeader(http.StatusOK) }

func tellingFails(w http.ResponseWriter, _ *http.Request, _ int) {
	w.WriteHeader(http.StatusInternalServerError)
}

// tellingAt has the app of an app session told at an address.
func tellingAt(address string) func(*store.AppSessionRow) {
	return func(row *store.AppSessionRow) { row.Tell = &store.AppTelling{Kind: KindOIDC, URL: address} }
}

// tellingMany writes n app sessions of an app that ended at a time and whose app is due to be told at an address.
func (b *ownersBench) tellingMany(t *testing.T, app Registered, address string, n int, atMs int64) {
	t.Helper()
	tell, err := json.Marshal(store.AppTelling{Kind: KindOIDC, URL: address})
	require.NoError(t, err)
	_, err = b.db.Exec(b.ctx, `
		INSERT INTO app_sessions (id, project_id, client_id, user_id, sid, began_at_ms, expires_at_ms, ended_at_ms,
			ended_why, tell, next_tell_at_ms)
		SELECT md5($1::text || '|' || $2::text || '|' || n), $1::text, $2::text, 'person-' || n, 'session-' || n,
			$4::bigint - 1000, $4::bigint + 1000, $4::bigint, 'session_ended', $5::jsonb, $4::bigint
		FROM generate_series(1, $3::integer) AS n`, b.project(), app.Client.ID, n, atMs, string(tell))
	require.NoError(t, err)
}

// tellingEnds ends every app session that somebody opened from their session.
func (b *ownersBench) tellingEnds(t *testing.T, p ownersHuman) {
	t.Helper()
	n, err := b.End(b.ctx, identity.Which{ProjectID: b.project(), SID: p.sid}, EndedSession)
	require.NoError(t, err)
	require.NotZero(t, n)
}

// tellingAll tells the apps of the project, which must work, and says how many words were taken.
func (b *ownersBench) tellingAll(t *testing.T) int {
	t.Helper()
	told, err := b.Tell(b.ctx)
	require.NoError(t, err)
	return told
}

// tellingTook says that the app of an app session took the word at a time, or 0 for never, and that nothing is left to
// be told.
func (b *ownersBench) tellingTook(t *testing.T, session identity.AppSession, atMs int64) {
	t.Helper()
	row := b.opening(t, session)
	assert.Equal(t, atMs, row.ToldAtMs)
	assert.Zero(t, row.NextTellAtMs)
	assert.Nil(t, row.Tell)
}

// tellingUntold says how many app sessions wait for their app to be told.
func (b *ownersBench) tellingUntold(t *testing.T) int {
	t.Helper()
	var n int
	require.NoError(t, b.db.QueryRow(b.ctx,
		`SELECT count(*) FROM app_sessions WHERE project_id = $1 AND next_tell_at_ms > 0`, b.project()).Scan(&n))
	return n
}

// tellingRead is what an app reads in a word, and tellingType the type in its header.
type tellingRead struct {
	jwtoken.Token
	Type string
}

// tellingReads reads a word as an app does: with a library of its own, the keys the project publishes and the clock of
// the bench.
func (b *ownersBench) tellingReads(t *testing.T, word string) tellingRead {
	t.Helper()
	published, err := jwt.JWKS(b.signer)
	require.NoError(t, err)
	keys, err := jwk.Parse(published)
	require.NoError(t, err)
	token, err := jwtoken.Parse([]byte(word), jwtoken.WithKeySet(keys), jwtoken.WithIssuer(ownersOrigin+IssuerPath),
		jwtoken.WithRequiredClaim("events"),
		jwtoken.WithClock(jwtoken.ClockFunc(func() time.Time { return time.UnixMilli(b.now()) })))
	require.NoError(t, err)
	message, err := jws.Parse([]byte(word))
	require.NoError(t, err)
	require.Len(t, message.Signatures(), 1)
	return tellingRead{Token: token, Type: message.Signatures()[0].ProtectedHeaders().Type()}
}

func TestTell(t *testing.T) {
	t.Parallel()

	t.Run("two apps are told, once each", func(t *testing.T) {
		t.Parallel()
		b := newTellingBench(t)
		wiki, reports := newTellingApp(t, tellingTakes), newTellingApp(t, tellingTakes)
		alice := b.person(t, "alice@example.com")
		first, _ := b.own(t)
		second, _ := b.own(t, ownersNamed("Reports"))
		inWiki := b.inside(t, first, alice, tellingAt(wiki.url))
		inReports := b.inside(t, second, alice, tellingAt(reports.url))
		assert.Zero(t, b.tellingAll(t), "nobody left")
		b.tellingEnds(t, alice)

		assert.Equal(t, 2, b.tellingAll(t))
		b.tellingTook(t, inWiki, b.now())
		b.tellingTook(t, inReports, b.now())
		require.Len(t, wiki.heard(), 1)
		require.Len(t, reports.heard(), 1)
		assert.Equal(t, inWiki.ID, b.tellingReads(t, wiki.heard()[0]).PrivateClaims()["sid"])
		assert.Equal(t, inReports.ID, b.tellingReads(t, reports.heard()[0]).PrivateClaims()["sid"])

		b.clock.Add(ownersHour)
		assert.Zero(t, b.tellingAll(t))
		assert.Len(t, wiki.heard(), 1)
	})

	t.Run("one takes no word, and the other is told all the same", func(t *testing.T) {
		t.Parallel()
		b := newTellingBench(t)
		down, up := newTellingApp(t, tellingFails), newTellingApp(t, tellingTakes)
		alice := b.person(t, "alice@example.com")
		first, _ := b.own(t)
		second, _ := b.own(t, ownersNamed("Reports"))
		waits := b.inside(t, first, alice, tellingAt(down.url))
		taken := b.inside(t, second, alice, tellingAt(up.url))
		b.tellingEnds(t, alice)

		assert.Equal(t, 1, b.tellingAll(t))
		b.tellingTook(t, taken, b.now())
		assert.Zero(t, b.opening(t, waits).ToldAtMs)
		assert.Equal(t, b.now()+5000, b.opening(t, waits).NextTellAtMs)

		assert.Zero(t, b.tellingAll(t), "its next time has not come")
		assert.Len(t, down.heard(), 1)
	})

	t.Run("more than one round", func(t *testing.T) {
		t.Parallel()
		b := newTellingBench(t)
		wiki := newTellingApp(t, tellingTakes)
		app, _ := b.own(t)
		b.tellingMany(t, app, wiki.url, 2*tellRound+1, b.now())

		assert.Equal(t, 2*tellRound+1, b.tellingAll(t))
		assert.Zero(t, b.tellingUntold(t))
		assert.Len(t, wiki.heard(), 2*tellRound+1)
	})

	t.Run("another server holds a part of its share at the same moment", func(t *testing.T) {
		t.Parallel()
		b := newTellingBench(t)
		wiki := newTellingApp(t, tellingTakes)
		app, _ := b.own(t)
		b.tellingMany(t, app, wiki.url, tellShare+5, b.now())

		require.NoError(t, b.db.InTx(b.ctx, func(ctx context.Context) error {
			held, err := b.db.Exec(ctx, `SELECT id FROM app_sessions WHERE project_id = $1
				ORDER BY next_tell_at_ms, id LIMIT 1 FOR UPDATE`, b.project())
			assert.EqualValues(t, 1, held.RowsAffected())
			assert.Equal(t, tellShare+4, b.tellingAll(t), "all but the one the other server holds")
			return err
		}))
		assert.Equal(t, 1, b.tellingUntold(t))
		assert.Equal(t, 1, b.tellingAll(t))
	})

	t.Run("two words at once for one app, and eight in all", func(t *testing.T) {
		t.Parallel()
		b := newTellingBench(t)
		var (
			mu        sync.Mutex
			under     = map[string]int{}
			all, most int
			mostOfOne int
			eight     = make(chan struct{})
			allThere  = sync.OnceFunc(func() { close(eight) })
		)
		// The first eight words are answered only once all of them are there.
		apps := newTellingApp(t, func(_ http.ResponseWriter, r *http.Request, _ int) {
			mu.Lock()
			all, under[r.URL.Path] = all+1, under[r.URL.Path]+1
			most, mostOfOne = max(most, all), max(mostOfOne, under[r.URL.Path])
			if all == tellAtOnce {
				allThere()
			}
			mu.Unlock()
			select {
			case <-eight:
			case <-r.Context().Done():
			}
			mu.Lock()
			all, under[r.URL.Path] = all-1, under[r.URL.Path]-1
			mu.Unlock()
		})
		b.d.Limits.ProjectApps = 5
		for i := range 5 {
			app, _ := b.own(t, ownersNamed(fmt.Sprintf("Wiki %d", i)))
			b.tellingMany(t, app, fmt.Sprintf("%s/%d", apps.url, i), 4, b.now())
		}

		assert.Equal(t, 20, b.tellingAll(t))
		mu.Lock()
		defer mu.Unlock()
		assert.Equal(t, 8, most)
		assert.Equal(t, 2, mostOfOne)
	})

	t.Run("an app that never answers gets no new word after five seconds", func(t *testing.T) {
		t.Parallel()
		b := newTellingBench(t)
		hangs := newTellingApp(t, func(_ http.ResponseWriter, r *http.Request, _ int) { <-r.Context().Done() })
		app, _ := b.own(t)
		b.tellingMany(t, app, hangs.url, 6, b.now())

		assert.Zero(t, b.tellingAll(t))
		assert.Len(t, hangs.heard(), tellOneApp)
		assert.Equal(t, 6, b.tellingUntold(t), "the others come back at their next time")
		lines := b.logs.FilterMessage("app not told").All()
		require.Len(t, lines, tellOneApp)
		assert.Equal(t, "no answer in time", lines[0].ContextMap()["error"])
	})

	t.Run("an app with many waiting that never answers holds up no other", func(t *testing.T) {
		t.Parallel()
		b := newTellingBench(t)
		other := make(chan struct{})
		var alone atomic.Bool
		hangs := newTellingApp(t, func(_ http.ResponseWriter, r *http.Request, _ int) {
			select {
			case <-other:
			case <-r.Context().Done():
				alone.Store(true) // The five seconds went by, and the other was not told in them.
			}
			panic(http.ErrAbortHandler)
		})
		wiki := newTellingApp(t, func(http.ResponseWriter, *http.Request, int) { close(other) })
		silent, _ := b.own(t, ownersNamed("Reports"))
		app, _ := b.own(t)
		b.tellingMany(t, silent, hangs.url, 3*tellRound, b.now()-1)
		b.tellingMany(t, app, wiki.url, 1, b.now())

		assert.Equal(t, 1, b.tellingAll(t))
		assert.False(t, alone.Load())
		assert.Equal(t, 3*tellRound, b.tellingUntold(t))
	})

	t.Run("it ends between two rounds", func(t *testing.T) {
		t.Parallel()
		b := newTellingBench(t)
		ctx, cancel := context.WithCancel(b.ctx)
		defer cancel()
		wiki := newTellingApp(t, func(_ http.ResponseWriter, _ *http.Request, n int) {
			if n == tellShare {
				cancel()
			}
		})
		app, _ := b.own(t)
		b.tellingMany(t, app, wiki.url, tellShare+7, b.now())

		told, err := b.Tell(ctx)
		require.NoError(t, err)
		assert.Equal(t, tellShare, told, "what was on its way is finished and written down")
		assert.Equal(t, 7, b.tellingUntold(t))
		assert.Equal(t, 7, b.tellingAll(t), "and the next run tells the others")
	})

	t.Run("it ends in the middle of a round", func(t *testing.T) {
		t.Parallel()
		b := newTellingBench(t)
		ctx, cancel := context.WithCancel(b.ctx)
		defer cancel()
		wiki := newTellingApp(t, func(http.ResponseWriter, *http.Request, int) { cancel() })
		app, _ := b.own(t)
		b.tellingMany(t, app, wiki.url, 20, b.now())

		told, err := b.Tell(ctx)
		require.NoError(t, err)
		assert.Len(t, wiki.heard(), told)
		assert.LessOrEqual(t, told, tellOneApp)
		assert.Equal(t, 20-told, b.tellingUntold(t))
		assert.Zero(t, b.stands(t, app.Client.ID).App.TellingFailsSinceMs, "the app did nothing wrong")
		b.clock.Add(5000)
		assert.Equal(t, 20-told, b.tellingAll(t))
	})

	t.Run("a store that fails is an error, and the others are told all the same", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		b := newTellingBench(t, cut.Into)
		wiki := newTellingApp(t, tellingTakes)
		app, _ := b.own(t)
		b.tellingMany(t, app, wiki.url, 5, b.now())
		loses := func(sql string) {
			lost := false
			cut.When(func(got string) storetest.Fate {
				if lost || !strings.Contains(got, sql) {
					return storetest.Answered
				}
				lost = true
				return storetest.Lost
			})
		}

		loses("FOR UPDATE OF s SKIP LOCKED")
		told, err := b.Tell(b.ctx)
		require.Error(t, err)
		assert.Zero(t, told)
		assert.Empty(t, wiki.heard())

		loses("SET told_at_ms")
		told, err = b.Tell(b.ctx)
		require.Error(t, err)
		assert.Equal(t, 4, told)
		cut.When(nil)
		assert.Len(t, wiki.heard(), 5)
		assert.Equal(t, 1, b.tellingUntold(t))
	})
}

// tellingDue takes the one app session that is due to be told, as a round does.
func (b *ownersBench) tellingDue(t *testing.T) store.AppSessionRow {
	t.Helper()
	due, err := b.d.Openings.Due(b.ctx, b.now(), tellShare, tellRound)
	require.NoError(t, err)
	require.Len(t, due, 1)
	return due[0]
}

// tellingNoKey cannot read the key that signs.
type tellingNoKey struct{ Signer }

func (tellingNoKey) SignLogoutToken(context.Context, map[string]any) (string, error) {
	return "", errTelling
}

func TestWord(t *testing.T) {
	t.Parallel()

	// leaves has Alice leave an app that answers as answer says.
	leaves := func(t *testing.T, b *ownersBench, answer func(http.ResponseWriter, *http.Request, int)) (*tellingApp, Registered, identity.AppSession) {
		t.Helper()
		wiki := newTellingApp(t, answer)
		app, _ := b.own(t)
		alice := b.person(t, "alice@example.com")
		session := b.inside(t, app, alice, tellingAt(wiki.url))
		b.tellingEnds(t, alice)
		b.logs.TakeAll()
		return wiki, app, session
	}
	says := func(t *testing.T, b *ownersBench) bool {
		t.Helper()
		taken, err := b.word(b.ctx, b.tellingDue(t))
		require.NoError(t, err)
		return taken
	}

	t.Run("taken", func(t *testing.T) {
		t.Parallel()
		b := newTellingBench(t)
		wiki, app, session := leaves(t, b, tellingTakes)
		assert.True(t, says(t, b))
		assert.Len(t, wiki.heard(), 1)
		b.tellingTook(t, session, b.now())
		assert.Equal(t, b.now(), b.stands(t, app.Client.ID).App.LastToldAtMs)
		assert.Empty(t, b.logs.TakeAll())
	})

	t.Run("refused, told again, and well again when it takes one", func(t *testing.T) {
		t.Parallel()
		b := newTellingBench(t)
		wiki, app, session := leaves(t, b, func(w http.ResponseWriter, r *http.Request, n int) {
			if n < 3 {
				tellingFails(w, r, n)
			}
		})
		first := b.now()
		assert.False(t, says(t, b))
		assert.Equal(t, first, b.stands(t, app.Client.ID).App.TellingFailsSinceMs)
		assert.Equal(t, first+5000, b.opening(t, session).NextTellAtMs)
		lines := b.logs.TakeAll()
		require.Len(t, lines, 1)
		assert.Equal(t, "app not told", lines[0].Message)
		said := lines[0].ContextMap()
		assert.Equal(t, app.Client.ID, said["client_id"])
		assert.Equal(t, session.ID, said["app_session_id"])
		assert.EqualValues(t, 1, said["tries"])
		assert.Equal(t, "it answered with 500", said["error"])
		assert.NotContains(t, fmt.Sprint(said), wiki.url)
		assert.NotContains(t, fmt.Sprint(said), wiki.heard()[0])

		b.clock.Add(5000)
		assert.False(t, says(t, b))
		assert.Equal(t, first, b.stands(t, app.Client.ID).App.TellingFailsSinceMs, "since the first of them")
		b.clock.Add(10_000)
		assert.True(t, says(t, b))
		assert.Zero(t, b.stands(t, app.Client.ID).App.TellingFailsSinceMs)
		b.tellingTook(t, session, b.now())
	})

	t.Run("after a day it is given up", func(t *testing.T) {
		t.Parallel()
		b := newTellingBench(t)
		_, _, session := leaves(t, b, tellingFails)
		b.clock.Add(tellForMs)
		assert.False(t, says(t, b))
		assert.NotZero(t, b.opening(t, session).NextTellAtMs, "the day is not over")
		assert.Zero(t, b.logs.FilterMessage("app never told").Len())

		b.clock.Add(10 * ownersMinute)
		assert.False(t, says(t, b))
		b.tellingTook(t, session, 0)
		assert.Equal(t, 1, b.logs.FilterMessage("app never told").Len())
		assert.Equal(t, 2, b.logs.FilterMessage("app not told").Len())
	})

	t.Run("a word that comes late is taken all the same", func(t *testing.T) {
		t.Parallel()
		b := newTellingBench(t)
		_, _, session := leaves(t, b, tellingTakes)
		b.clock.Add(2 * tellForMs)
		assert.True(t, says(t, b))
		b.tellingTook(t, session, b.now())
	})

	t.Run("a SAML app is told in its own words, and may answer with a redirect", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		b.d.HTTP = tellingClient(t, "127.0.0.0/8", "::1/128")
		said := make(chan string, 2)
		wiki := newTellingApp(t, func(w http.ResponseWriter, r *http.Request, _ int) {
			said <- r.PostFormValue(samlAsks)
			http.Redirect(w, r, "/bye", http.StatusFound)
		})
		app, _ := b.own(t, samlApp())
		alice := b.person(t, "alice@example.com")
		session := b.inside(t, app, alice, func(row *store.AppSessionRow) {
			row.Tell = &store.AppTelling{Kind: KindSAML, URL: wiki.url, NameID: alice.id}
		})
		b.tellingEnds(t, alice)

		assert.True(t, says(t, b.ownersBench))
		require.Len(t, said, 1)
		word, err := base64.StdEncoding.DecodeString(<-said)
		require.NoError(t, err)
		assert.Contains(t, string(word), session.ID)
		b.tellingTook(t, session, b.now())
	})

	t.Run("our own key cannot be read", func(t *testing.T) {
		t.Parallel()
		b := newTellingBench(t)
		wiki, app, session := leaves(t, b, tellingTakes)
		b.d.Signer = tellingNoKey{b.signer}
		assert.False(t, says(t, b))
		assert.Empty(t, wiki.heard())
		assert.Equal(t, b.now(), b.stands(t, app.Client.ID).App.TellingFailsSinceMs)
		assert.Equal(t, 1, b.logs.FilterMessage("the word to an app was not made").Len())
		assert.Equal(t, 1, b.logs.FilterMessage("app not told").Len())

		b.d.Signer = b.signer
		b.clock.Add(5000)
		assert.True(t, says(t, b), "it is tried again like any other")
		b.tellingTook(t, session, b.now())
	})

	t.Run("nowhere to tell", func(t *testing.T) {
		t.Parallel()
		b := newTellingBench(t)
		wiki, _, session := leaves(t, b, tellingTakes)
		row := b.tellingDue(t)
		row.Tell = nil
		taken, err := b.word(b.ctx, row)
		require.NoError(t, err)
		assert.False(t, taken)
		assert.Empty(t, wiki.heard())
		b.tellingTook(t, session, 0)
	})

	t.Run("a store that fails is an error", func(t *testing.T) {
		t.Parallel()
		for name, answer := range map[string]func(http.ResponseWriter, *http.Request, int){
			"of a word that was taken": tellingTakes, "of one that was not": tellingFails,
		} {
			cut := &storetest.Cut{}
			b := newTellingBench(t, cut.Into)
			_, _, session := leaves(t, b, answer)
			b.clock.Add(tellForMs + 1)
			row := b.tellingDue(t)
			askingLoses(t, cut, func() error {
				taken, err := b.word(b.ctx, row)
				if err != nil {
					assert.False(t, taken, name)
				}
				return err
			})
			assert.Zero(t, b.opening(t, session).NextTellAtMs, name)
		}
	})
}

// tellingSilent takes what it is sent and never answers.
type tellingSilent struct{}

func (tellingSilent) RoundTrip(r *http.Request) (*http.Response, error) {
	<-r.Context().Done()
	return nil, r.Context().Err()
}

func TestPost(t *testing.T) {
	t.Parallel()
	word := form{Field: "logout_token", Value: "a+b/c=d e&f"}

	for name, c := range map[string]struct {
		answer          http.HandlerFunc
		redirectIsTaken bool
		says            string
	}{
		"200":        {func(http.ResponseWriter, *http.Request) {}, false, ""},
		"204":        {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }, false, ""},
		"400":        {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadRequest) }, false, "it answered with 400"},
		"500":        {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) }, true, "it answered with 500"},
		"a redirect": {func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/next", http.StatusFound) }, false, "it answered with 302"},
		"a redirect where that is taken": {
			func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/next", http.StatusSeeOther) }, true, "",
		},
		"an answer that never ends": {func(w http.ResponseWriter, _ *http.Request) {
			for {
				if _, err := w.Write(make([]byte, answerMost)); err != nil {
					return
				}
			}
		}, false, ""},
		"no answer at all": {func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }, false, "it was not reached"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			asked := make(chan *http.Request, 2)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if err := r.ParseForm(); err != nil {
					panic(http.ErrAbortHandler)
				}
				asked <- r
				c.answer(w, r)
			}))
			t.Cleanup(server.Close)
			s := New(Deps{HTTP: tellingClient(t, "127.0.0.0/8", "::1/128")})

			err := s.post(t.Context(), server.URL+"/ended?from=here", word, c.redirectIsTaken)
			if c.says == "" {
				require.NoError(t, err)
			} else {
				require.EqualError(t, err, c.says)
			}
			require.Len(t, asked, 1, "it is asked once, and no redirect is followed")
			r := <-asked
			assert.Equal(t, http.MethodPost, r.Method)
			assert.Equal(t, "/ended?from=here", r.URL.String())
			assert.Equal(t, "application/x-www-form-urlencoded", r.Header.Get("Content-Type"))
			assert.Equal(t, url.Values{"logout_token": {word.Value}}, r.PostForm)
		})
	}

	t.Run("an address inside the network", func(t *testing.T) {
		t.Parallel()
		inside := newTellingApp(t, tellingTakes)
		s := New(Deps{HTTP: tellingClient(t)})
		require.EqualError(t, s.post(t.Context(), inside.url, word, false), "its address is not one to call")
		assert.Empty(t, inside.heard())
	})

	t.Run("nobody is there", func(t *testing.T) {
		t.Parallel()
		server := httptest.NewServer(http.NotFoundHandler())
		server.Close()
		s := New(Deps{HTTP: tellingClient(t, "127.0.0.0/8", "::1/128")})
		require.EqualError(t, s.post(t.Context(), server.URL, word, false), "it was not reached")
		require.EqualError(t, s.post(t.Context(), "http://wiki.example.com:port/", word, false), "its address is none")
	})

	t.Run("no answer in time", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			s := New(Deps{HTTP: &http.Client{Transport: tellingSilent{}}})
			began := time.Now()
			err := s.post(t.Context(), "https://wiki.example.com/ended", word, false)
			require.EqualError(t, err, "no answer in time")
			assert.Equal(t, 5*time.Second, time.Since(began))
		})
	})
}

func TestLogoutToken(t *testing.T) {
	t.Parallel()
	b := newTokensBench(t)
	b.clock.Add(tokensAgo) // The word is good for two minutes only.
	app, _ := b.own(t)
	row := store.AppSessionRow{AppSession: b.inside(t, app, b.person(t, "alice@example.com"))}
	row.TellTries = 3

	f, err := b.logoutToken(b.ctx, row)
	require.NoError(t, err)
	assert.Equal(t, "logout_token", f.Field)

	read := b.tellingReads(t, f.Value)
	assert.Equal(t, "logout+jwt", read.Type)
	assert.Equal(t, []string{app.Client.ID}, read.Audience())
	assert.Equal(t, row.UserID, read.Subject())
	assert.Equal(t, row.ID, read.PrivateClaims()["sid"])
	assert.Equal(t, 2*time.Minute, read.Expiration().Sub(read.IssuedAt()))

	keys := rp.NewRemoteKeySet(b.web(), ownersOrigin+KeysPath)
	verifier := rp.NewIDTokenVerifier(ownersOrigin+IssuerPath, app.Client.ID, keys,
		rp.WithNonce(func(context.Context) string { return tokensNonce }))
	_, err = rp.VerifyIDToken[*oidc.IDTokenClaims](b.ctx, f.Value, verifier)
	require.ErrorIs(t, err, oidc.ErrNonceInvalid, "no app takes it for a sign-in")

	b.d.Signer = tellingNoKey{b.signer}
	f, err = b.logoutToken(b.ctx, row)
	require.ErrorIs(t, err, errTelling)
	assert.Empty(t, f)
	b.d.Signer, b.d.Origins = b.signer, tokensOrigin{fault: errTelling}
	f, err = b.logoutToken(b.ctx, row)
	require.ErrorIs(t, err, errTelling)
	assert.Empty(t, f)
}

func TestLogoutClaims(t *testing.T) {
	t.Parallel()
	row := store.AppSessionRow{
		AppSession: identity.AppSession{
			ID: "opened", ProjectID: "project", ClientID: "wiki", UserID: "alice", SID: "session", TenantID: "acme",
			AppRole: "Editor", BeganAtMs: 1, ExpiresAtMs: 2, EndedAtMs: 3, EndedWhy: EndedSuspended, TellTries: 2,
		},
		Tell: &store.AppTelling{Kind: KindOIDC, URL: "https://wiki.example.com/ended", NameID: "alice@acme.example"},
	}
	// These and no others: no nonce, no name, no address and no reason.
	assert.Equal(t, map[string]any{
		"iss":    "https://auth.example.com/oidc",
		"aud":    "wiki",
		"iat":    int64(1_800_000_000),
		"exp":    int64(1_800_000_120),
		"jti":    "opened-2",
		"sub":    "alice",
		"sid":    "opened",
		"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
	}, logoutClaims("https://auth.example.com/oidc", row, 1_800_000_000_999))
}

func TestWatch(t *testing.T) {
	t.Parallel()
	cut := &storetest.Cut{}
	b := newTellingBench(t, cut.Into)
	meters, read := meteringRead(t)
	b.d.Meters = meters
	alice, bob := b.person(t, "alice@example.com"), b.person(t, "bob@example.com")
	wiki, _ := b.own(t)
	seen := func(t *testing.T) (untold, blind float64) {
		t.Helper()
		require.NoError(t, b.Watch(b.ctx))
		ours := "project_id=" + b.project()
		require.Contains(t, read(meteringUntold), ours)
		require.Contains(t, read(meteringBlind), ours)
		return read(meteringUntold)[ours], read(meteringBlind)[ours]
	}

	untold, blind := seen(t)
	assert.Zero(t, untold, "nothing waits")
	assert.Zero(t, blind)

	b.inside(t, wiki, alice, ownersUntil(b.now()+3*ownersDay))
	b.inside(t, wiki, bob)
	b.tellingEnds(t, bob)
	b.clock.Add(-1000)
	untold, _ = seen(t)
	assert.Zero(t, untold, "the clock of whoever ended it is ahead")
	b.clock.Add(91_500)
	untold, blind = seen(t)
	assert.InDelta(t, 90.5, untold, 1e-9, "one waits")
	assert.Zero(t, blind, "a day has not passed")

	b.clock.Add(ownersDay)
	_, blind = seen(t)
	assert.InDelta(t, 1, blind, 0, "somebody is inside, and nothing is heard of the app")
	require.NoError(t, b.d.Apps.Saw(b.ctx, wiki.Client.ID, store.SeenAsking, b.now()))
	_, blind = seen(t)
	assert.Zero(t, blind)

	askingLoses(t, cut, func() error { return b.Watch(b.ctx) })
}
