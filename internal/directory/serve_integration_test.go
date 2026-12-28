package directory

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/scim"
)

// serveOff is the message by which a directory switches somebody off.
const serveOff = `{"schemas":["` + scim.SchemaPatchOp + `"],"Operations":[{"op":"replace","path":"active","value":false}]}`

// serveAnswer is an answer as it came over the wire, without the time it was sent at.
type serveAnswer struct {
	Status int
	Header http.Header
	Body   string
}

// serveOver calls a directory over HTTP, as one does.
func serveOver(ctx context.Context, t *testing.T, server *httptest.Server, method, path, token, body string) serveAnswer {
	t.Helper()
	r, err := http.NewRequestWithContext(ctx, method, server.URL+path, strings.NewReader(body))
	require.NoError(t, err)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	answer, err := server.Client().Do(r)
	require.NoError(t, err)
	defer func() { require.NoError(t, answer.Body.Close()) }()
	text, err := io.ReadAll(answer.Body)
	require.NoError(t, err)
	answer.Header.Del("Date")
	return serveAnswer{Status: answer.StatusCode, Header: answer.Header, Body: string(text)}
}

// serveFound are the ids in an answer to a directory that looked for people, and how many it says there are.
func serveFound(t *testing.T, answer serveAnswer) (ids []string, total int) {
	t.Helper()
	require.Equal(t, http.StatusOK, answer.Status, answer.Body)
	var found scim.ListResponse
	require.NoError(t, json.Unmarshal([]byte(answer.Body), &found))
	for _, person := range found.Resources {
		ids = append(ids, person.ID)
	}
	return ids, found.TotalResults
}

func TestTheFenceAroundEachToken(t *testing.T) {
	t.Parallel()
	w, ctx := newLeaving(t)
	serveProject(ctx, t, w)
	server := httptest.NewUnstartedServer(w)
	server.Config.BaseContext = func(net.Listener) context.Context { return ctx }
	server.Start()
	t.Cleanup(server.Close)

	// Each directory sends one person, and somebody has an account that none of them made.
	directories := []struct{ tenantID, address, externalID, id string }{
		{tenantID: w.acme, address: "alice@acme.example", externalID: "a-1"},
		{tenantID: w.beta, address: "bob@beta.example", externalID: "b-1"},
		{tenantID: "", address: "carol@home.example"},
	}
	ids := []string{identity.NewID()}
	for i, d := range directories {
		person := strings.Replace(answerSent(d.address), "{", `{"externalId":"`+d.externalID+`",`, 1)
		answer := serveOver(ctx, t, server, http.MethodPost, leavingAt(d.tenantID)+"/Users", w.secrets[d.tenantID], person)
		require.Equal(t, http.StatusCreated, answer.Status, answer.Body)
		var sent scim.Resource
		require.NoError(t, json.Unmarshal([]byte(answer.Body), &sent))
		directories[i].id = sent.ID
		account := moveHeld(ctx, t, w, d.address)
		require.NotEmpty(t, account)
		ids = append(ids, sent.ID, account)
	}
	own := w.gives(ctx, t, w.addAccount(ctx, t, ""), "dave@home.example", leavingProved)
	ids = append(ids, own.UserID)
	type look struct{ of, filter string }
	looks := []look{{own.UserID, `userName eq "dave@home.example"`}, {own.UserID, `emails eq "dave@home.example"`}}
	for _, d := range directories {
		looks = append(looks, look{d.id, `userName eq "` + d.address + `"`}, look{d.id, `emails eq "` + d.address + `"`})
		if d.externalID != "" {
			looks = append(looks, look{d.id, `externalId eq "` + d.externalID + `"`})
		}
	}

	bodies := map[string]string{
		http.MethodGet: "", http.MethodPost: answerSent("mallory@acme.example"), http.MethodPut: answerSent("mallory@acme.example"),
		http.MethodPatch: serveOff, http.MethodDelete: "",
	}
	tokens := []string{"", companyTokenPrefix + "a-guess"}
	for _, d := range directories {
		tokens = append(tokens, w.secrets[d.tenantID])
	}
	// The first refused call of each directory within a minute is written to its audit list, and no other is.
	refused := serveOver(ctx, t, server, http.MethodGet, leavingAt(w.acme)+"/Users", "", "")
	require.Equal(t, http.StatusUnauthorized, refused.Status)
	for _, d := range directories[1:] {
		require.Equal(t, refused, serveOver(ctx, t, server, http.MethodGet, leavingAt(d.tenantID)+"/Users", "", ""))
	}
	before := w.everything(ctx, t)

	for _, d := range directories {
		users := leavingAt(d.tenantID) + "/Users"
		for _, token := range tokens {
			if token == w.secrets[d.tenantID] {
				continue
			}
			for method, body := range bodies {
				for _, path := range append([]string{users}, serveItems(users, ids)...) {
					require.Equal(t, refused, serveOver(ctx, t, server, method, path, token, body), "%s %s", method, path)
				}
			}
		}
	}
	require.Equal(t, before, w.everything(ctx, t), "a token at a path that is not its own does nothing")

	for _, d := range directories {
		users, token := leavingAt(d.tenantID)+"/Users", w.secrets[d.tenantID]
		found, total := serveFound(t, serveOver(ctx, t, server, http.MethodGet, users, token, ""))
		assert.Equal(t, []string{d.id}, found)
		assert.Equal(t, 1, total)
		require.Equal(t, http.StatusOK, serveOver(ctx, t, server, http.MethodGet, users+"/"+d.id, token, "").Status)

		none := serveOver(ctx, t, server, http.MethodGet, users+"/"+identity.NewID(), token, "")
		require.Equal(t, http.StatusNotFound, none.Status)
		for _, id := range ids {
			if id == d.id {
				continue
			}
			for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodPatch, http.MethodDelete} {
				got := serveOver(ctx, t, server, method, users+"/"+id, token, bodies[method])
				require.Equal(t, none, got, "%s of somebody else's is as of an id that never was", method)
			}
			posted := serveOver(ctx, t, server, http.MethodPost, users+"/"+id, token, bodies[http.MethodPost])
			require.Equal(t, http.StatusMethodNotAllowed, posted.Status)
		}
		for _, l := range looks {
			found, total := serveFound(t, serveOver(ctx, t, server, http.MethodGet, users+"?filter="+url.QueryEscape(l.filter), token, ""))
			if l.of == d.id {
				assert.Equal(t, []string{d.id}, found, l.filter)
				continue
			}
			assert.Empty(t, found, l.filter)
			assert.Zero(t, total, l.filter)
		}
	}
	assert.Equal(t, before, w.everything(ctx, t), "nor does one that asks for somebody of another directory")
}

// serveItems are the paths of single people under a collection.
func serveItems(users string, ids []string) []string {
	items := make([]string, len(ids))
	for i, id := range ids {
		items[i] = users + "/" + id
	}
	return items
}

func TestRefusedCallsLeaveATrace(t *testing.T) {
	t.Parallel()
	const guess = companyTokenPrefix + "a-guess-that-nobody-should-read"

	t.Run("a thousand guesses", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		users := leavingAt(w.acme) + "/Users"
		for i := range 1000 {
			w.clock.Store(leavingNow + int64(i)*(auditedEveryMs-1)/999)
			require.Equal(t, http.StatusUnauthorized, w.asks(ctx, http.MethodGet, users, guess, "").Code)
		}
		lines := w.auditLines(ctx, t, "")
		require.Len(t, lines, 1, "a thousand within a minute are one line")
		assert.Equal(t, string(audit.EventSCIMAuthFailed), lines[0].EventType)
		assert.Equal(t, w.acme, lines[0].TenantID)
		assert.JSONEq(t, `{"reason":"directory_token_unknown","refusals_not_recorded":0}`, string(lines[0].Details))

		w.clock.Store(leavingNow + auditedEveryMs)
		require.Equal(t, http.StatusUnauthorized, w.asks(ctx, http.MethodGet, users, guess, "").Code)
		lines = w.auditLines(ctx, t, "")
		require.Len(t, lines, 2)
		assert.JSONEq(t, `{"reason":"directory_token_unknown","refusals_not_recorded":999}`, string(lines[0].Details))
		assert.NotContains(t, w.written(ctx, t), guess)
	})

	t.Run("where there is no token to guess", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		_, err := w.tokens.End(ctx, w.acme)
		require.NoError(t, err)
		for _, tenantID := range []string{w.acme, identity.NewID()} {
			for range 10 {
				require.Equal(t, http.StatusUnauthorized, w.asks(ctx, http.MethodGet, leavingAt(tenantID)+"/Users", guess, "").Code)
			}
		}
		assert.Empty(t, w.auditLines(ctx, t, ""))
		assert.NotContains(t, w.written(ctx, t), guess)
	})

	t.Run("the audit list does not answer", func(t *testing.T) {
		t.Parallel()
		config, err := pgxpool.ParseConfig(storetest.DSN(t)) // Its own, as nobody else can write to a list that is locked.
		require.NoError(t, err)
		w, ctx := newLeaving(t, leavingConns, func(c *pgxpool.Config) { c.ConnConfig = config.ConnConfig })
		var answer *httptest.ResponseRecorder
		err = w.db.InTx(ctx, func(holds context.Context) error {
			if _, err := w.db.Exec(holds, `LOCK TABLE audit_events`); err != nil {
				return err
			}
			soon, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			answer = w.asks(soon, http.MethodGet, leavingAt(w.acme)+"/Users", guess, "")
			return nil
		})
		require.NoError(t, err)
		assert.Equal(t, http.StatusUnauthorized, answer.Code)
		serveFailure(t, answer)
		assert.Empty(t, w.auditLines(ctx, t, ""))
		assert.Len(t, w.logged("directory_refusal_not_audited"), 1)
		assert.NotContains(t, w.written(ctx, t), guess)
	})
}
