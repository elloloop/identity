package event

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// onceMaker is a call that makes one row and answers with its id, as one that makes a company does.
type onceMaker struct {
	s    *Service
	db   *store.DB
	runs atomic.Int32
}

func newOnceMaker(db *store.DB) *onceMaker {
	return &onceMaker{s: New(Deps{DB: db, Requests: store.NewClientRequests(db), Log: zap.NewNop()}), db: db}
}

func (m *onceMaker) call(ctx context.Context, requestID string, request proto.Message) (string, error) {
	var made string
	err := m.s.Once(ctx, requestID, request, &made, func(ctx context.Context) error {
		m.runs.Add(1)
		made = identity.NewID()
		_, err := m.db.Exec(ctx, `
			INSERT INTO groups (id, project_id, name, created_at_ms, updated_at_ms) VALUES ($1, $2, $1, 1, 1)`,
			made, identity.ProjectOf(ctx).ID)
		return err
	})
	if err != nil {
		return "", err
	}
	return made, nil
}

// onceMade are the ids of what was made in the project of ctx.
func onceMade(ctx context.Context, t *testing.T, db *store.DB) []string {
	t.Helper()
	var ids []string
	require.NoError(t, db.QueryRow(ctx, `SELECT coalesce(array_agg(id ORDER BY id), '{}') FROM groups WHERE project_id = $1`,
		identity.ProjectOf(ctx).ID).Scan(&ids))
	return ids
}

// onceBy is ctx for a call that somebody makes.
func onceBy(ctx context.Context, userID, procedure string) context.Context {
	return identity.WithCaller(ctx, identity.Caller{UserID: userID, Procedure: procedure})
}

// onceRefused checks that err is the refusal with this code and reason.
func onceRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, code, refused.Code)
	assert.Equal(t, reason, refused.Reason)
}

// onceChild asks for a child's account: a request with a password and a step-up in it.
func onceChild() *identitypb.CreateManagedChildAccountRequest {
	return &identitypb.CreateManagedChildAccountRequest{
		Username: "bobby", DisplayName: "Bobby", Password: "correct horse", StepUpPassword: "battery staple", ClientRequestId: "one",
	}
}

func TestServiceOnce(t *testing.T) {
	t.Parallel()
	db, project := storetest.New(t)
	call := newOnceMaker(db)
	ctx := onceBy(project, "alice", "CreateManagedChildAccount")

	t.Run("without an id it runs each time and keeps nothing", func(t *testing.T) {
		ctx := onceBy(storetest.Project(t, db), "alice", "CreateManagedChildAccount")
		first, err := call.call(ctx, "", onceChild())
		require.NoError(t, err)
		second, err := call.call(ctx, "", onceChild())
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{first, second}, onceMade(ctx, t, db))
		assert.Zero(t, onceKept(ctx, t, db))
	})

	first, err := call.call(ctx, "one", onceChild())
	require.NoError(t, err)
	require.Equal(t, []string{first}, onceMade(ctx, t, db))

	for name, change := range map[string]func(*identitypb.CreateManagedChildAccountRequest){
		"again": func(*identitypb.CreateManagedChildAccountRequest) {},
		"again with another password and another step-up": func(r *identitypb.CreateManagedChildAccountRequest) {
			r.Password, r.StepUpPassword = "another horse", ""
			r.StepUpPasskey = &identitypb.PasskeyReauthentication{ChallengeId: "challenge", CredentialJson: "{}"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			request, before := onceChild(), call.runs.Load()
			change(request)
			again, err := call.call(ctx, "one", request)
			require.NoError(t, err)
			assert.Equal(t, first, again)
			assert.Equal(t, before, call.runs.Load(), "nothing ran")
			assert.Equal(t, []string{first}, onceMade(ctx, t, db))
		})
	}

	t.Run("the id with another name is refused", func(t *testing.T) {
		request, before := onceChild(), call.runs.Load()
		request.DisplayName = "Alice"
		_, err := call.call(ctx, "one", request)
		onceRefused(t, err, connect.CodeAlreadyExists, refusal.RequestIDReused)
		assert.NotContains(t, err.Error(), "Bobby", "it does not tell what the first asked for")
		assert.Equal(t, before, call.runs.Load())
		again, err := call.call(ctx, "one", onceChild())
		require.NoError(t, err)
		assert.Equal(t, first, again, "the first keeps its answer")
	})

	for name, other := range map[string]context.Context{
		"another caller":  onceBy(project, "bob", "CreateManagedChildAccount"),
		"a credential":    identity.WithCaller(project, identity.Caller{Credential: "alice", Procedure: "CreateManagedChildAccount"}),
		"another call":    onceBy(project, "alice", "CreateTenant"),
		"another project": onceBy(storetest.Project(t, db), "alice", "CreateManagedChildAccount"),
	} {
		t.Run("the same id of "+name+" runs", func(t *testing.T) {
			made, err := call.call(other, "one", onceChild())
			require.NoError(t, err)
			assert.NotEqual(t, first, made)
			assert.Contains(t, onceMade(other, t, db), made)
		})
	}

	t.Run("a call that fails leaves its id free", func(t *testing.T) {
		ctx := onceBy(storetest.Project(t, db), "alice", "CreateTenant")
		errMade := errors.New("no room")
		var made string
		err := call.s.Once(ctx, "one", onceChild(), &made, func(ctx context.Context) error {
			_, err := call.db.Exec(ctx, `
				INSERT INTO groups (id, project_id, name, created_at_ms, updated_at_ms) VALUES ($1, $2, $1, 1, 1)`,
				identity.NewID(), identity.ProjectOf(ctx).ID)
			require.NoError(t, err)
			return errMade
		})
		require.ErrorIs(t, err, errMade)
		assert.Empty(t, onceMade(ctx, t, db))
		assert.Zero(t, onceKept(ctx, t, db))

		made, err = call.call(ctx, "one", onceChild())
		require.NoError(t, err)
		assert.Equal(t, []string{made}, onceMade(ctx, t, db))
	})

	t.Run("a call whose result may not be kept is undone", func(t *testing.T) {
		ctx := onceBy(storetest.Project(t, db), "alice", "CreateTenant")
		var made struct{ ClientSecret string }
		err := call.s.Once(ctx, "one", onceChild(), &made, func(context.Context) error {
			made.ClientSecret = "shown once"
			return nil
		})
		require.ErrorContains(t, err, "ClientSecret")
		assert.NotContains(t, err.Error(), "shown once")
		assert.Zero(t, onceKept(ctx, t, db))
	})

	t.Run("two at once run it once", func(t *testing.T) {
		ctx := onceBy(storetest.Project(t, db), "alice", "CreateTenant")
		var made [2]string
		var errs [2]error
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range made {
			wg.Go(func() {
				<-start
				made[i], errs[i] = call.call(ctx, "one", onceChild())
			})
		}
		close(start)
		wg.Wait()
		require.NoError(t, errors.Join(errs[:]...))
		assert.Equal(t, made[0], made[1])
		assert.Equal(t, []string{made[0]}, onceMade(ctx, t, db))
	})

	t.Run("an id of 129 bytes", func(t *testing.T) {
		before := call.runs.Load()
		_, err := call.call(ctx, strings.Repeat("a", 129), onceChild())
		onceRefused(t, err, connect.CodeInvalidArgument, refusal.RequestIDInvalid)
		assert.Equal(t, before, call.runs.Load())
	})

	t.Run("a caller who is nobody", func(t *testing.T) {
		before := call.runs.Load()
		_, err := call.call(project, "one", onceChild())
		require.Error(t, err)
		var refused *identity.Refusal
		assert.NotErrorAs(t, err, &refused, "it is a fault of ours")
		assert.Equal(t, before, call.runs.Load())
	})
}

// onceKept is how many requests of the project of ctx are kept.
func onceKept(ctx context.Context, t *testing.T, db *store.DB) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRow(ctx, `SELECT count(*) FROM client_requests WHERE project_id = $1`,
		identity.ProjectOf(ctx).ID).Scan(&n))
	return n
}

// The sweep may take the row of a request just as it is sent again: it is found, and then it is not there to be read.
func TestServiceOnceWhileItsRowIsSwept(t *testing.T) {
	t.Parallel()
	other, project := storetest.New(t)
	cut := &storetest.Cut{}
	db, _ := storetest.New(t, cut.Into)
	ctx := onceBy(project, "alice", "CreateTenant")
	call := newOnceMaker(db)
	first, err := call.call(ctx, "one", onceChild())
	require.NoError(t, err)

	swept := 0
	cut.When(func(sql string) storetest.Fate {
		if swept == 0 && strings.HasPrefix(sql, "SELECT") && strings.Contains(sql, "FROM client_requests") {
			tag, err := other.Exec(ctx, `DELETE FROM client_requests WHERE project_id = $1`, identity.ProjectOf(ctx).ID)
			assert.NoError(t, err)
			swept += int(tag.RowsAffected())
		}
		return storetest.Answered
	})
	second, err := call.call(ctx, "one", onceChild())
	require.NoError(t, err)
	cut.When(nil)
	assert.Equal(t, 1, swept)
	assert.NotEqual(t, first, second, "the id is new again")
	again, err := call.call(ctx, "one", onceChild())
	require.NoError(t, err)
	assert.Equal(t, second, again)
	assert.Len(t, onceMade(ctx, t, db), 2)
}

func TestFitsRequestID(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		id   string
		want bool
	}{
		"128 bytes":                         {strings.Repeat("a", 128), true},
		"129 bytes":                         {strings.Repeat("a", 129), false},
		"a space and a sign":                {"order 7/2", true},
		"a line's end":                      {"one\n", false},
		"a zero":                            {"one\x00", false},
		"a control character past ASCII":    {"one\u0085", false},
		"not UTF-8":                         {"one\xff", false},
		"letters of three bytes, 126 bytes": {strings.Repeat("क", 42), true},
		"letters of three bytes, 129 bytes": {strings.Repeat("क", 43), false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, test.want, fitsRequestID(test.id))
		})
	}
}

// onceCounted is a result with numbers and a yes or no, whatever their names.
type onceCounted struct {
	SessionsEnded     int
	AppPasswordsEnded int
	LinkSent          bool
	Names             []string `json:"names"`
	Next              *onceCounted
}

// onceEmbedded is a result whose secret is in a type it is made of.
type onceEmbedded struct {
	onceInner

	ID string
}

type onceInner struct {
	Value string `json:"refresh_token"`
}

func TestKeepable(t *testing.T) {
	t.Parallel()
	id := "acme"
	var noString *string
	var noMessage *identitypb.TenantInvitation
	for name, test := range map[string]struct {
		result   any
		wantID   string
		wantKept string // no JSON is nothing kept
		fault    string // part of the error
	}{
		"an id":        {result: &id, wantID: "acme", wantKept: `{}`},
		"a message":    {result: &identitypb.PasskeyReauthentication{ChallengeId: "one"}, wantKept: `{"challengeId":"one"}`},
		"a struct":     {result: &onceCounted{SessionsEnded: 2, AppPasswordsEnded: 1, Names: []string{"a"}}, wantKept: `{"SessionsEnded":2,"AppPasswordsEnded":1,"LinkSent":false,"names":["a"],"Next":null}`},
		"a list":       {result: &[]int{1, 2}, wantKept: `[1,2]`},
		"nil":          {},
		"no pointer":   {result: id, fault: "no pointer"},
		"a nil string": {result: noString, fault: "no pointer"},
		"a nil message": {
			result: noMessage, fault: "no pointer",
		},
		"a field ClientSecret":             {result: &struct{ ClientSecret string }{"shown once"}, fault: "ClientSecret"},
		"a secret by its name in the JSON": {result: &onceEmbedded{}, fault: "onceInner.Value"},
		"a list of links":                  {result: &struct{ Links []string }{}, fault: "Links"},
		"a password below a map":           {result: &map[string]struct{ PasswordHash string }{}, fault: "PasswordHash"},
		"bytes":                            {result: &struct{ Sealed []byte }{}, fault: "uint8"},
		"JSON that somebody else wrote":    {result: &struct{ Details json.RawMessage }{}, fault: reflect.TypeFor[json.RawMessage]().String()},
		"a field that can hold anything":   {result: &struct{ Other any }{}, fault: "interface"},
		"a message with a secret":          {result: &identitypb.SetSignInConnectionRequest{ClientSecret: "shown once"}, fault: "client_secret"},
		"a secret the JSON does not have": {result: &struct {
			ID     string `json:"id"`
			Secret string `json:"-"`
		}{"acme", "shown once"}, wantKept: `{"id":"acme"}`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			gotID, kept, err := keepable(test.result)
			if test.fault != "" {
				require.ErrorContains(t, err, test.fault)
				assert.NotContains(t, err.Error(), "shown once")
				assert.Empty(t, kept)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, test.wantID, gotID)
			if test.wantKept == "" {
				assert.Empty(t, kept)
				return
			}
			assert.JSONEq(t, test.wantKept, string(kept))
		})
	}
}

func TestFill(t *testing.T) {
	t.Parallel()
	kept := func(t *testing.T, result any) store.ClientRequest {
		t.Helper()
		id, as, err := keepable(result)
		require.NoError(t, err)
		return store.ClientRequest{ResultID: id, Result: as}
	}

	t.Run("an id there and back", func(t *testing.T) {
		t.Parallel()
		id, got := "acme", "from before"
		require.NoError(t, fill(kept(t, &id), &got))
		assert.Equal(t, "acme", got)
	})
	t.Run("a message there and back", func(t *testing.T) {
		t.Parallel()
		want := &identitypb.PasskeyReauthentication{ChallengeId: "one"}
		got := &identitypb.PasskeyReauthentication{CredentialJson: "from before"}
		require.NoError(t, fill(kept(t, want), got))
		assert.True(t, proto.Equal(want, got), "got %v", got)
	})
	t.Run("a struct there and back", func(t *testing.T) {
		t.Parallel()
		want := onceCounted{SessionsEnded: 1 << 60, Names: []string{"a", "b"}, Next: &onceCounted{LinkSent: true}}
		got := onceCounted{AppPasswordsEnded: 7}
		require.NoError(t, fill(kept(t, &want), &got))
		assert.Equal(t, want, got)
	})
	t.Run("nothing there and back", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, fill(kept(t, nil), nil))
	})

	t.Run("one field more", func(t *testing.T) {
		t.Parallel()
		var counted onceCounted
		require.NoError(t, fill(store.ClientRequest{Result: []byte(`{"SessionsEnded": 2, "KeysEnded": 1}`)}, &counted))
		assert.Equal(t, onceCounted{SessionsEnded: 2}, counted)
		message := &identitypb.PasskeyReauthentication{}
		require.NoError(t, fill(store.ClientRequest{Result: []byte(`{"challengeId": "one", "newer": 1}`)}, message))
		assert.Equal(t, "one", message.GetChallengeId())
	})

	var id string
	for name, test := range map[string]struct {
		row    store.ClientRequest
		result any
	}{
		"an id into a struct":        {store.ClientRequest{ResultID: "acme", Result: []byte(`{}`)}, &onceCounted{}},
		"an id into a message":       {store.ClientRequest{ResultID: "acme", Result: []byte(`{}`)}, &identitypb.PasskeyReauthentication{}},
		"a struct into an id":        {store.ClientRequest{Result: []byte(`{"SessionsEnded": 2}`)}, &id},
		"a list into a struct":       {store.ClientRequest{Result: []byte(`["alice@acme.example"]`)}, &onceCounted{}},
		"a number into a text":       {store.ClientRequest{Result: []byte(`{"challengeId": ["alice@acme.example"]}`)}, &identitypb.PasskeyReauthentication{}},
		"into something not pointed": {store.ClientRequest{Result: []byte(`{}`)}, onceCounted{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := fill(test.row, test.result)
			require.Error(t, err)
			assert.NotContains(t, err.Error(), "alice", "it quotes nothing of what was kept")
		})
	}
}
