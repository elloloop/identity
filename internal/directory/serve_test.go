package directory

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/scim"
)

// serveProject gives the project a directory of its own.
func serveProject(ctx context.Context, t *testing.T, w *leavingWorld) {
	t.Helper()
	token, digest := newToken(projectTokenPrefix)
	require.NoError(t, w.projectTokens.Set(ctx, digest, 1))
	w.secrets[""] = token
}

// serveFailure is the answer to a request that failed, in the form SCIM gives it.
func serveFailure(t *testing.T, answer *httptest.ResponseRecorder) scim.ErrorResponse {
	t.Helper()
	var said scim.ErrorResponse
	require.NoError(t, json.Unmarshal(answer.Body.Bytes(), &said))
	assert.Equal(t, "application/scim+json", answer.Header().Get("Content-Type"))
	assert.Equal(t, []string{scim.SchemaError}, said.Schemas)
	assert.Equal(t, strconv.Itoa(answer.Code), said.Status)
	return said
}

// serveUnread is a body that nobody should read. It keeps whether anybody did.
type serveUnread struct {
	mu   sync.Mutex
	read bool
}

func (b *serveUnread) Read([]byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.read = true
	return 0, io.EOF
}

func (b *serveUnread) Close() error { return nil }

func TestServeHTTP(t *testing.T) {
	t.Parallel()

	t.Run("whose token is served where", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		serveProject(ctx, t, w)
		project := identity.ProjectOf(ctx).ID
		for _, c := range []struct {
			name, token, path string
			want              int
		}{
			{"a company's at its own path", w.acme, leavingAt(w.acme) + "/Users", http.StatusOK},
			{"a company's at its own path, with the project named", w.acme, "/scim/v2/projects/" + project + "/tenants/" + w.acme + "/Users", http.StatusOK},
			{"a company's at another company's path", w.acme, leavingAt(w.beta) + "/Users", http.StatusUnauthorized},
			{"a company's at the project's path", w.acme, leavingAt("") + "/ServiceProviderConfig", http.StatusUnauthorized},
			{"the project's at its own path", "", leavingAt("") + "/ServiceProviderConfig", http.StatusOK},
			{"the project's at a company's path", "", leavingAt(w.acme) + "/Users", http.StatusUnauthorized},
			{"a path that is none", w.acme, "/scim/v2/tenants/", http.StatusNotFound},
		} {
			answer := w.asks(ctx, http.MethodGet, c.path, w.secrets[c.token], "")
			assert.Equal(t, c.want, answer.Code, c.name)
			switch c.want {
			case http.StatusOK:
				assert.Empty(t, answer.Header().Get("WWW-Authenticate"), c.name)
			case http.StatusUnauthorized:
				assert.Equal(t, "The token is missing or is not this directory's.", serveFailure(t, answer).Detail, c.name)
			case http.StatusNotFound:
				assert.Equal(t, "There is no directory at this address.", serveFailure(t, answer).Detail, c.name)
			}
		}
	})

	t.Run("a project that is not active", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		answer := w.asks(ctx, http.MethodGet, "/scim/v2/projects/suspended/tenants/"+w.acme+"/Users", w.secrets[w.acme], "")
		assert.Equal(t, http.StatusUnauthorized, answer.Code, "nobody learns whether it is there")
		serveFailure(t, answer)
		lines := w.logged(refusal.MsgAuth)
		require.Len(t, lines, 1)
		assert.Equal(t, string(refusal.DirectoryProjectOff), lines[0]["reason"])
		assert.Equal(t, "suspended", lines[0]["project_id"])
	})

	t.Run("another project than the address stands for", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		w.mainProject = "another"
		answer := w.asks(ctx, http.MethodGet, "/scim/v2/projects/third/tenants/"+w.acme+"/Users", w.secrets[w.acme], "")
		assert.Equal(t, http.StatusNotFound, answer.Code)
		serveFailure(t, answer)
	})

	t.Run("the projects cannot be read", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		w.projects.err = errLeavingFault
		answer := w.asks(ctx, http.MethodGet, leavingAt(w.acme)+"/Users", w.secrets[w.acme], "")
		assert.Equal(t, http.StatusServiceUnavailable, answer.Code)
		serveFailure(t, answer)
	})

	t.Run("the store does not answer", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		w, ctx := newLeaving(t, cut.Into)
		cut.When(func(string) storetest.Fate { return storetest.Lost })
		answer := w.asks(ctx, http.MethodGet, leavingAt(w.acme)+"/Users", w.secrets[w.acme], "")
		cut.When(nil)
		assert.Equal(t, http.StatusServiceUnavailable, answer.Code, "the token may be right")
		assert.Equal(t, "30", answer.Header().Get("Retry-After"))
		assert.Equal(t, "Please try again.", serveFailure(t, answer).Detail)
	})

	t.Run("a body over the limit", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		body := func(size int) string {
			start, end := `{"schemas":["`+scim.SchemaUser+`"],"userName":"alice@acme.example","nickName":"`, `"}`
			return start + strings.Repeat("a", size-len(start)-len(end)) + end
		}
		answer := w.asks(ctx, http.MethodPost, leavingAt(w.acme)+"/Users", w.secrets[w.acme], body(maxBody+1))
		assert.Equal(t, http.StatusRequestEntityTooLarge, answer.Code)
		serveFailure(t, answer)
		people, err := w.people.Count(ctx, w.acme, nil)
		require.NoError(t, err)
		assert.Zero(t, people)
		answer = w.asks(ctx, http.MethodPost, leavingAt(w.acme)+"/Users", w.secrets[w.acme], body(maxBody))
		assert.Equal(t, http.StatusCreated, answer.Code, "one of exactly the limit is taken")
	})

	t.Run("what the store is told of the call", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		var caller identity.Caller
		var project string
		w.names.seen = func(ctx context.Context) {
			caller, project = identity.CallerOf(ctx), identity.ProjectOf(ctx).ID
		}
		outcome := &observability.RequestOutcome{}
		looksUp := leavingAt(w.acme) + "/Users?filter=" + url.QueryEscape(`userName eq "alice@acme.example"`)
		answer := w.asks(observability.WithRequestOutcome(ctx, outcome), http.MethodGet, looksUp, w.secrets[w.acme], "")
		require.Equal(t, http.StatusOK, answer.Code)
		assert.Equal(t, identity.Caller{
			Procedure: "SCIM GET", Credential: "directory", Network: leavingFrom, UserAgent: leavingUserAgent,
		}, caller)
		assert.Equal(t, identity.ProjectOf(ctx).ID, project)
		callers := outcome.Snapshot().VerifiedCallerIDs
		require.Len(t, callers, 1)
		assert.Contains(t, callers[0], "tenant:"+w.acme, "the request's own log line says which directory it was")
	})

	t.Run("what the project's store is told of the call", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		serveProject(ctx, t, w)
		var caller identity.Caller
		w.names.seen = func(ctx context.Context) { caller = identity.CallerOf(ctx) }
		looksUp := leavingAt("") + "/Users?filter=" + url.QueryEscape(`userName eq "alice@home.example"`)
		require.Equal(t, http.StatusOK, w.asks(ctx, http.MethodGet, looksUp, w.secrets[""], "").Code)
		assert.Equal(t, "credential:project_directory", caller.By())
	})
}

func TestServeHTTPReadsNothingFirst(t *testing.T) {
	t.Parallel()
	var seen struct {
		sync.Mutex
		statements []string
	}
	cut := &storetest.Cut{}
	w, ctx := newLeaving(t, cut.Into)
	w.names.seen = func(context.Context) { t.Error("something of the request was read as an address") }
	cut.When(func(sql string) storetest.Fate {
		seen.Lock()
		defer seen.Unlock()
		seen.statements = append(seen.statements, sql)
		return storetest.Answered
	})
	for _, authorization := range []string{"", "Basic YWxpY2U6", "Bearer dir_a-guess", "Bearer " + w.secrets[w.beta]} {
		body := &serveUnread{}
		r := httptest.NewRequestWithContext(ctx, http.MethodPost, leavingAt(w.acme)+"/Users", body)
		r.Header.Set("Authorization", authorization)
		answer := httptest.NewRecorder()
		w.ServeHTTP(answer, r)
		assert.Equal(t, http.StatusUnauthorized, answer.Code)
		assert.False(t, body.read, "the body of a request that is refused stays where it is")
	}
	cut.When(nil)
	seen.Lock()
	defer seen.Unlock()
	assert.NotEmpty(t, seen.statements)
	for _, sql := range seen.statements {
		assert.NotContains(t, sql, "directory_people")
	}
}

func TestPeopleOf(t *testing.T) {
	t.Parallel()
	s := &Service{}
	assert.Equal(t, companyStore{s: s, tenantID: "acme-1"}, s.peopleOf(asked{projectID: "p1", tenantID: "acme-1"}))
	assert.Equal(t, projectStore{s: s}, s.peopleOf(asked{projectID: "p1"}))
}

func TestListen(t *testing.T) {
	t.Parallel()

	t.Run("each reason", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		serveProject(ctx, t, w)
		revoked := w.addCompany(ctx, t, "Revoked")
		_, err := w.tokens.End(ctx, revoked)
		require.NoError(t, err)
		for _, c := range []struct {
			name, tenantID, authorization string
			want                          refusal.Reason
		}{
			{"right", w.acme, "Bearer " + w.secrets[w.acme], ""},
			{"the project's own", "", "Bearer " + w.secrets[""], ""},
			{"another company's", w.acme, "Bearer " + w.secrets[w.beta], refusal.DirectoryTokenUnknown},
			{"the project's for a company", w.acme, "Bearer " + w.secrets[""], refusal.DirectoryTokenUnknown},
			{"a company's for the project", "", "Bearer " + w.secrets[w.acme], refusal.DirectoryTokenUnknown},
			{"no header", w.acme, "", refusal.DirectoryTokenMissing},
			{"another scheme", w.acme, "Basic " + w.secrets[w.acme], refusal.DirectoryTokenMissing},
			{"one that was revoked", revoked, "Bearer " + w.secrets[revoked], refusal.DirectoryTokenNone},
			{"a company that is not there", identity.NewID(), "Bearer " + w.secrets[w.acme], refusal.DirectoryTokenNone},
			{"a company that is not there, and no header", identity.NewID(), "", refusal.DirectoryTokenNone},
		} {
			got, err := w.listen(ctx, asked{projectID: identity.ProjectOf(ctx).ID, tenantID: c.tenantID}, c.authorization)
			require.NoError(t, err, c.name)
			assert.Equal(t, c.want, got, c.name)
		}
	})

	t.Run("a project without a directory", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		got, err := w.listen(ctx, asked{projectID: identity.ProjectOf(ctx).ID}, "Bearer "+w.secrets[w.acme])
		require.NoError(t, err)
		assert.Equal(t, refusal.DirectoryTokenNone, got)
	})

	t.Run("the one before", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		before := "Bearer " + w.secrets[w.acme]
		token, digest := newToken(companyTokenPrefix)
		require.NoError(t, w.tokens.Rotate(ctx, w.acme, digest, leavingAdmin, leavingNow, leavingNow+1000))
		at := asked{projectID: identity.ProjectOf(ctx).ID, tenantID: w.acme}
		for _, c := range []struct {
			authorization string
			atMs          int64
			want          refusal.Reason
		}{
			{before, leavingNow, ""},
			{"Bearer " + token, leavingNow, ""},
			{before, leavingNow + 1000, refusal.DirectoryTokenUnknown},
			{"Bearer " + token, leavingNow + 1000, ""},
		} {
			w.clock.Store(c.atMs)
			got, err := w.listen(ctx, at, c.authorization)
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		}
	})

	t.Run("a store that fails", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		w, ctx := newLeaving(t, cut.Into)
		serveProject(ctx, t, w)
		project := identity.ProjectOf(ctx).ID
		for _, c := range []struct {
			name, tenantID, lost string
		}{
			{"a company's token cannot be read", w.acme, "SELECT"},
			{"the project's token cannot be read", "", "SELECT"},
			{"that it was heard from cannot be written", w.acme, "UPDATE directory_tokens"},
		} {
			cut.When(func(sql string) storetest.Fate {
				if strings.Contains(sql, c.lost) {
					return storetest.Lost
				}
				return storetest.Answered
			})
			got, err := w.listen(ctx, asked{projectID: project, tenantID: c.tenantID}, "Bearer "+w.secrets[c.tenantID])
			cut.When(nil)
			require.Error(t, err, c.name)
			assert.Empty(t, got, c.name)
			assert.NotContains(t, err.Error(), w.secrets[c.tenantID], c.name)
		}
	})

	t.Run("that it was heard from is written once in a minute", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		at := asked{projectID: identity.ProjectOf(ctx).ID, tenantID: w.acme}
		heard := func() int64 {
			row, err := w.tokens.ByTenant(ctx, w.acme)
			require.NoError(t, err)
			return row.LastHeardAtMs
		}
		for _, c := range []struct {
			name          string
			authorization string
			atMs, want    int64
		}{
			{"a request that is refused", "Bearer " + w.secrets[w.beta], leavingNow, 0},
			{"the first", "Bearer " + w.secrets[w.acme], leavingNow, leavingNow},
			{"one within the minute", "Bearer " + w.secrets[w.acme], leavingNow + heardEveryMs - 1, leavingNow},
			{"one after it", "Bearer " + w.secrets[w.acme], leavingNow + heardEveryMs, leavingNow + heardEveryMs},
		} {
			w.clock.Store(c.atMs)
			_, err := w.listen(ctx, at, c.authorization)
			require.NoError(t, err)
			assert.Equal(t, c.want, heard(), c.name)
		}
	})
}

// The token is looked at once more when the turn of a message comes, as an admin may have taken it away meanwhile.
func TestWriteAsksForTheTokenAgain(t *testing.T) {
	t.Parallel()
	w, ctx := newLeaving(t)
	serveProject(ctx, t, w)
	sentWith := func(token string) context.Context {
		return context.WithValue(ctx, spokenKey{}, spokenWith{token: token})
	}
	carriedOut := func(ctx context.Context, tenantID string) (bool, error) {
		done := false
		err := w.write(ctx, tenantID, func(context.Context) error {
			done = true
			return nil
		})
		return done, err
	}
	taken := func(ctx context.Context, tenantID, why string) {
		done, err := carriedOut(ctx, tenantID)
		require.NoError(t, err, why)
		assert.True(t, done, why)
	}
	refused := func(ctx context.Context, tenantID, why string) {
		done, err := carriedOut(ctx, tenantID)
		var r *identity.Refusal
		require.ErrorAs(t, err, &r, why)
		assert.Equal(t, connect.CodeUnauthenticated, r.Code, why)
		assert.Equal(t, refusal.DirectoryTokenUnknown, r.Reason, why)
		assert.False(t, done, why)
	}

	first := w.secrets[w.acme]
	taken(sentWith(first), w.acme, "the token in use")
	refused(sentWith(w.secrets[w.beta]), w.acme, "another company's")

	next, digest := newToken(companyTokenPrefix)
	require.NoError(t, w.tokens.Rotate(ctx, w.acme, digest, leavingAdmin, leavingNow, leavingNow+1000))
	taken(sentWith(first), w.acme, "the one before, in its time")
	w.clock.Store(leavingNow + 1000)
	refused(sentWith(first), w.acme, "the one before, after its time")
	taken(sentWith(next), w.acme, "the new one")

	_, err := w.tokens.End(ctx, w.acme)
	require.NoError(t, err)
	refused(sentWith(next), w.acme, "one that was revoked")
	taken(ctx, w.acme, "what an admin decides carries no token")

	project := w.secrets[""]
	taken(sentWith(project), "", "the project's own")
	serveProject(ctx, t, w)
	refused(sentWith(project), "", "the project's own, after it was replaced")
}

func TestBearer(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, header, want string
	}{
		{"Bearer", "Bearer dir_token", "dir_token"},
		{"bearer", "bearer dir_token", "dir_token"},
		{"two spaces", "Bearer  dir_token", "dir_token"},
		{"a space after", "Bearer dir_token ", "dir_token"},
		{"Basic", "Basic dir_token", ""},
		{"the scheme alone", "Bearer", ""},
		{"the scheme and spaces", "Bearer  ", ""},
		{"the token without a scheme", "dir_token", ""},
		{"a space before the scheme", " Bearer dir_token", ""},
		{"empty", "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			token, there := bearer(c.header)
			assert.Equal(t, c.want, token)
			assert.Equal(t, c.want != "", there)
		})
	}
}
