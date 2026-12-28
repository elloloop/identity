package event

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/events"
)

// newsWrite writes events in a transaction of their own.
func newsWrite(ctx context.Context, s *Service, list ...identity.Event) error {
	return s.db.InTx(ctx, func(ctx context.Context) error { return s.Write(ctx, list...) })
}

// newsWoken returns the projects whose events a server is to send now, and forgets them.
func newsWoken(s *Service) []string {
	projects := []string{}
	for len(s.wake) > 0 {
		projects = append(projects, <-s.wake)
	}
	return projects
}

func TestServiceWrite(t *testing.T) {
	t.Parallel()

	t.Run("each listener gets the types it wants, and people are told", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		ctx = newsWays(ctx, identity.ProjectWays{AddressInTokens: true})
		project := identity.ProjectOf(ctx).ID
		newsListener(ctx, t, db, "1-all")
		newsListener(ctx, t, db, "2-domains", "domain.verified")
		newsListener(ctx, t, db, "3-members", "member.paused", "member.joined")
		s, teller := newsService(t, db)

		require.NoError(t, newsWrite(ctx, s, identity.Event{
			Type: "member.paused", TenantID: "acme", UserID: "bob", Role: identity.RoleAdmin, Address: "bob@acme.example",
		}))
		rows := newsWaiting(ctx, t, db)
		require.Len(t, rows, 2)
		assert.Equal(t, []string{"1-all", "3-members"}, []string{rows[0].SubscriptionID, rows[1].SubscriptionID})
		assert.Equal(t, rows[0].EventID, rows[1].EventID)
		assert.NotEmpty(t, rows[0].EventID)
		assert.Equal(t, newsNow, rows[0].CreatedAtMs)
		want, err := json.Marshal(map[string]any{
			"id": rows[0].EventID, "type": "member.paused", "project_id": project, "tenant_id": "acme", "user_id": "bob",
			"role": "admin", "address": "bob@acme.example", "count": 0, "at_ms": newsNow,
		})
		require.NoError(t, err)
		assert.JSONEq(t, string(want), string(rows[0].Payload))
		assert.JSONEq(t, string(want), string(rows[1].Payload))
		assert.Equal(t, []string{project}, newsWoken(s))

		assert.Equal(t, []newsTold{{Kind: "place_paused", Inside: true, About: identity.Told{
			ProjectID: project, EventID: rows[0].EventID, UserID: "bob", TenantID: "acme", Fields: map[string]string{},
		}}}, teller.told)
	})

	t.Run("what an event brings stays", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		newsListener(ctx, t, db, "all")
		s, _ := newsService(t, db)
		id := identity.NewID()
		event := identity.Event{ID: id, Type: "rule.shuts_out", ProjectID: identity.ProjectOf(ctx).ID, TenantID: "acme", Count: 4, AtMs: 7}
		require.NoError(t, newsWrite(ctx, s, event, event), "one id twice")
		rows := newsWaiting(ctx, t, db)
		require.Len(t, rows, 1, "is one row for each listener")
		assert.Equal(t, []any{id, int64(7)}, []any{rows[0].EventID, rows[0].CreatedAtMs})
		assert.InDelta(t, 4, newsPayload(t, rows[0].Payload)["count"], 0)
	})

	t.Run("a change that is undone leaves nothing", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		newsListener(ctx, t, db, "all")
		s, _ := newsService(t, db)
		require.ErrorIs(t, db.InTx(ctx, func(ctx context.Context) error {
			require.NoError(t, s.Write(ctx, identity.Event{Type: "member.joined", TenantID: "acme", UserID: "bob"}))
			return errNewsFail
		}), errNewsFail)
		assert.Empty(t, newsWaiting(ctx, t, db))
		assert.Empty(t, newsWoken(s))
	})

	t.Run("a message that cannot be written undoes the change", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		newsListener(ctx, t, db, "all")
		s, teller := newsService(t, db)
		teller.fail = errNewsFail
		require.ErrorIs(t, newsWrite(ctx, s, identity.Event{Type: "member.paused", TenantID: "acme", UserID: "bob"}), errNewsFail)
		assert.Empty(t, newsWaiting(ctx, t, db))
	})

	t.Run("faults", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		newsListener(ctx, t, db, "all")
		s, _ := newsService(t, db)
		good := identity.Event{Type: "member.paused", TenantID: "acme", UserID: "bob"}
		require.ErrorContains(t, s.Write(ctx, good), "member.paused", "outside a transaction")
		require.NoError(t, s.Write(ctx), "nothing to write is no fault anywhere")

		cases := []struct {
			name  string
			event identity.Event
			says  string
		}{
			{"a type nobody knows", identity.Event{Type: "member.jioned"}, `"member.jioned"`},
			{"a type of the audit list", identity.Event{Type: "entered"}, `"entered"`},
			{"another project's", identity.Event{Type: "member.joined", ProjectID: "another"}, "another project"},
			{"of an account that is not there", identity.Event{Type: "user.updated", UserID: "nobody"}, "not there"},
			{"of no account", identity.Event{Type: "user.updated"}, "not there"},
		}
		for _, c := range cases {
			require.ErrorContains(t, newsWrite(ctx, s, good, c.event), c.says, c.name)
		}
		assert.Empty(t, newsWaiting(ctx, t, db))
		assert.Empty(t, newsWoken(s))
	})

	t.Run("an account is as the transaction left it", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		ctx = newsWays(ctx, identity.ProjectWays{AddressInTokens: true})
		storetest.Accounts(ctx, t, db, 1)
		alice, project := storetest.AccountID(ctx, 1), identity.ProjectOf(ctx).ID
		newsMain(ctx, t, db, 1, "alice@home.example")
		newsListener(ctx, t, db, "all")
		s, _ := newsService(t, db)
		require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
			_, err := db.Exec(ctx, `UPDATE users SET name = 'Alice' WHERE project_id = $1 AND id = $2`, project, alice)
			require.NoError(t, err)
			return s.Write(ctx, identity.Event{Type: "user.updated", UserID: alice})
		}))
		rows := newsWaiting(ctx, t, db)
		require.Len(t, rows, 1)
		got := newsPayload(t, rows[0].Payload)
		assert.Equal(t, map[string]any{
			"id": alice, "email": "alice@home.example", "email_verified": true, "name": "Alice", "status": "active",
		}, got["user"])
		assert.Equal(t, time.UnixMilli(newsNow).UTC().Format(time.RFC3339Nano), got["occurred_at"])
	})

	t.Run("an account that goes is in its last event", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		storetest.Accounts(ctx, t, db, 1)
		alice, project := storetest.AccountID(ctx, 1), identity.ProjectOf(ctx).ID
		newsListener(ctx, t, db, "all")
		s, _ := newsService(t, db)
		require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
			require.NoError(t, s.Write(ctx, identity.Event{Type: "user.deleted", UserID: alice}))
			_, err := db.Exec(ctx, `DELETE FROM users WHERE project_id = $1 AND id = $2`, project, alice)
			return err
		}))
		rows := newsWaiting(ctx, t, db)
		require.Len(t, rows, 1)
		user, ok := newsPayload(t, rows[0].Payload)["user"].(map[string]any)
		require.True(t, ok)
		assert.Equal(t, "Person 1", user["name"])
	})

	t.Run("of two accounts that became one, the one that stays is told", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		storetest.Accounts(ctx, t, db, 2)
		stays, gone := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2)
		newsListener(ctx, t, db, "all")
		s, teller := newsService(t, db)
		_, err := db.Exec(ctx, `UPDATE users SET merged_into_user_id = $3 WHERE project_id = $1 AND id = $2`,
			identity.ProjectOf(ctx).ID, gone, stays)
		require.NoError(t, err)
		require.NoError(t, newsWrite(ctx, s, identity.Event{Type: "user.merged", UserID: gone, MergedIntoUserID: stays}))

		require.Len(t, teller.told, 1)
		assert.Equal(t, []string{"accounts_merged", stays}, []string{teller.told[0].Kind, teller.told[0].About.UserID})
		rows := newsWaiting(ctx, t, db)
		require.Len(t, rows, 1)
		got := newsPayload(t, rows[0].Payload)
		assert.Equal(t, []any{gone, stays}, []any{got["user_id"], got["merged_into_user_id"]}, "listeners read which one went")
		user, ok := got["user"].(map[string]any)
		require.True(t, ok)
		assert.Equal(t, []any{gone, stays}, []any{user["id"], user["merged_into_user_id"]})
	})
}

func TestServiceEmit(t *testing.T) {
	t.Parallel()
	at := time.Date(2027, time.March, 4, 5, 6, 7, int(89*time.Millisecond), time.UTC)
	robot := events.User{
		ID: "robot", Email: "robot@acme.example", Name: "Build robot", Status: "active", EmailVerified: true, Kind: "non_human",
		OwnerUserID: "alice", PendingOwnerUserID: "bob",
	}
	const user = `"id": "robot", "name": "Build robot", "status": "active", "email_verified": true, "kind": "non_human",
		"owner_user_id": "alice", "pending_owner_user_id": "bob"`

	cases := []struct {
		name  string
		ways  identity.ProjectWays
		event events.Event
		want  string // without the id and the project
	}{
		{
			"as it always was, with the new fields beside",
			identity.ProjectWays{AddressInTokens: true},
			events.Event{Type: events.EventUserCreated, TenantID: "acme", OccurredAt: at, User: robot},
			`{"type": "user.created", "tenant_id": "acme", "occurred_at": "2027-03-04T05:06:07.089Z",
				"user": {"email": "robot@acme.example", ` + user + `},
				"user_id": "robot", "role": "", "address": "", "count": 0, "at_ms": 1804136767089}`,
		},
		{
			"in a project that keeps addresses out of tokens",
			identity.ProjectWays{},
			events.Event{Type: events.EventUserUpdated, OccurredAt: at, User: robot},
			`{"type": "user.updated", "tenant_id": "", "occurred_at": "2027-03-04T05:06:07.089Z",
				"user": {"email": "", ` + user + `},
				"user_id": "robot", "role": "", "address": "", "count": 0, "at_ms": 1804136767089}`,
		},
		{
			"with no time of its own",
			identity.ProjectWays{},
			events.Event{Type: events.EventUserDeactivated, User: events.User{ID: "alice"}},
			`{"type": "user.deactivated", "tenant_id": "", "occurred_at": "2027-01-15T08:00:00.123Z",
				"user": {"id": "alice", "email": "", "email_verified": false},
				"user_id": "alice", "role": "", "address": "", "count": 0, "at_ms": 1800000000123}`,
		},
		{
			"of an account that went into another one",
			identity.ProjectWays{},
			events.Event{Type: events.EventUserMerged, OccurredAt: at, User: events.User{ID: "bob", MergedIntoUserID: "alice"}},
			`{"type": "user.merged", "tenant_id": "", "occurred_at": "2027-03-04T05:06:07.089Z",
				"user": {"id": "bob", "email": "", "email_verified": false, "merged_into_user_id": "alice"},
				"user_id": "bob", "role": "", "address": "", "count": 0, "at_ms": 1804136767089, "merged_into_user_id": "alice"}`,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			db, ctx := storetest.New(t)
			ctx = newsWays(ctx, c.ways)
			newsListener(ctx, t, db, "all")
			s, teller := newsService(t, db)
			c.event.ID = identity.NewID()
			require.NoError(t, s.Emit(ctx, c.event))
			rows := newsWaiting(ctx, t, db)
			require.Len(t, rows, 1)
			assert.Equal(t, c.event.ID, rows[0].EventID)
			want := newsPayload(t, []byte(c.want))
			want["id"], want["project_id"] = c.event.ID, identity.ProjectOf(ctx).ID
			assert.Equal(t, want, newsPayload(t, rows[0].Payload))
			assert.Equal(t, []string{identity.ProjectOf(ctx).ID}, newsWoken(s))
			if c.event.Type != events.EventUserMerged {
				assert.Empty(t, teller.told)
				return
			}
			require.Len(t, teller.told, 1)
			assert.Equal(t, "alice", teller.told[0].About.UserID)
		})
	}

	t.Run("faults", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		newsListener(ctx, t, db, "all")
		s, _ := newsService(t, db)
		alice := events.User{ID: "alice"}
		for name, e := range map[string]events.Event{
			"a type that is not about an account": {ID: "1", Type: "member.joined", User: alice},
			"no type":                             {ID: "1", User: alice},
			"no id":                               {Type: events.EventUserCreated, User: alice},
			"another project's":                   {ID: "1", Type: events.EventUserCreated, ProjectID: "another", User: alice},
			"a merge into nothing":                {ID: "1", Type: events.EventUserMerged, User: alice},
		} {
			require.Error(t, s.Emit(ctx, e), name)
		}
		assert.Empty(t, newsWaiting(ctx, t, db))
	})
}

func TestServiceKeep(t *testing.T) {
	t.Parallel()
	joined := func() payload {
		return payload{Event: identity.Event{ID: identity.NewID(), Type: "member.joined", AtMs: 5}}
	}

	t.Run("a server that sends nothing keeps nothing", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		newsListener(ctx, t, db, "all")
		s, _ := newsService(t, db, func(d *Deps) { d.Sending.On = false })
		require.NoError(t, s.keep(ctx, joined()))
		assert.Empty(t, newsWaiting(ctx, t, db))
		assert.Empty(t, newsWoken(s))
	})

	t.Run("nobody listens", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		newsListener(ctx, t, db, "domains", "domain.verified")
		s, _ := newsService(t, db)
		require.NoError(t, s.keep(ctx, joined()))
		require.NoError(t, s.keep(ctx))
		assert.Empty(t, newsWaiting(ctx, t, db))
		assert.Empty(t, newsWoken(s))
	})

	t.Run("the sender wakes once the change is committed", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		newsListener(ctx, t, db, "all")
		s, _ := newsService(t, db)
		require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
			require.NoError(t, s.keep(ctx, joined(), joined()))
			assert.Empty(t, newsWoken(s), "not before")
			return nil
		}))
		assert.Equal(t, []string{identity.ProjectOf(ctx).ID}, newsWoken(s))
		assert.Len(t, newsWaiting(ctx, t, db), 2)

		require.ErrorIs(t, db.InTx(ctx, func(ctx context.Context) error {
			require.NoError(t, s.keep(ctx, joined()))
			return errNewsFail
		}), errNewsFail)
		assert.Empty(t, newsWoken(s), "and not for one that was undone")
		assert.Len(t, newsWaiting(ctx, t, db), 2)
	})

	t.Run("where no more projects fit, the write goes on and the row waits", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		newsListener(ctx, t, db, "all")
		s, _ := newsService(t, db)
		for len(s.wake) < cap(s.wake) {
			s.wake <- "another"
		}
		require.NoError(t, s.keep(ctx, joined()))
		assert.Len(t, newsWaiting(ctx, t, db), 1)
		assert.NotContains(t, newsWoken(s), identity.ProjectOf(ctx).ID)
	})
}

func TestPayloadOf(t *testing.T) {
	t.Parallel()
	alice := &store.EventUser{ID: "alice", Email: "alice@home.example", EmailVerified: true, Name: "Alice", Status: "active"}
	joined := identity.Event{
		ID: "1", Type: "member.joined", ProjectID: "p", TenantID: "acme", UserID: "bob", Role: "member", Address: "bob@acme.example", AtMs: 1800000000123,
	}
	verified := identity.Event{ID: "2", Type: "domain.verified", ProjectID: "p", TenantID: "acme", Address: "acme.example", AtMs: 5}
	created := identity.Event{ID: "3", Type: "user.created", ProjectID: "p", UserID: "alice", AtMs: 1800000000123}
	revoked := identity.Event{ID: "4", Type: "non_human.key_revoked", ProjectID: "p", UserID: "bob", Count: 2, AtMs: 5, NonHumanID: "robot"}

	const (
		joinedHead   = `"id": "1", "type": "member.joined", "project_id": "p", "tenant_id": "acme", "user_id": "bob", "role": "member", "count": 0, "at_ms": 1800000000123`
		verifiedBody = `{"id": "2", "type": "domain.verified", "project_id": "p", "tenant_id": "acme", "user_id": "", "role": "",
			"address": "acme.example", "count": 0, "at_ms": 5}`
		createdHead = `"id": "3", "type": "user.created", "project_id": "p", "tenant_id": "", "user_id": "alice", "role": "",
			"address": "", "count": 0, "at_ms": 1800000000123, "occurred_at": "2027-01-15T08:00:00.123Z"`
	)
	cases := []struct {
		name      string
		event     identity.Event
		user      *store.EventUser
		addresses bool
		want      string
	}{
		{"a place", joined, nil, true, `{` + joinedHead + `, "address": "bob@acme.example"}`},
		{"a place, where addresses are kept out of tokens", joined, nil, false, `{` + joinedHead + `, "address": ""}`},
		{"a domain", verified, nil, true, verifiedBody},
		{"a domain, which is nobody's address", verified, nil, false, verifiedBody},
		{"an account", created, alice, true, `{` + createdHead + `, "user":
			{"id": "alice", "email": "alice@home.example", "email_verified": true, "name": "Alice", "status": "active"}}`},
		{"an account, where addresses are kept out of tokens", created, alice, false, `{` + createdHead + `, "user":
			{"id": "alice", "email": "", "email_verified": true, "name": "Alice", "status": "active"}}`},
		{"keys of a non-human identity", revoked, nil, false, `{"id": "4", "type": "non_human.key_revoked", "project_id": "p", "tenant_id": "",
			"user_id": "bob", "role": "", "address": "", "count": 2, "at_ms": 5, "non_human_id": "robot"}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			body, err := json.Marshal(payloadOf(c.event, c.user, c.addresses))
			require.NoError(t, err)
			assert.JSONEq(t, c.want, string(body))
		})
	}
	assert.Equal(t, "alice@home.example", alice.Email, "the account that was given is as it was")
}

func TestKnown(t *testing.T) {
	t.Parallel()
	for _, eventType := range slices.Concat(identity.EventTypes, []string{
		"user.created", "user.updated", "user.deactivated", "user.deleted", "user.merged",
	}) {
		assert.True(t, known(eventType), eventType)
	}
	for _, eventType := range []string{"", "entered", "member", "MEMBER.JOINED", "user.renamed"} {
		assert.False(t, known(eventType), "%q", eventType)
	}
}

func TestAboutAccount(t *testing.T) {
	t.Parallel()
	assert.True(t, aboutAccount("user.deleted"))
	assert.False(t, aboutAccount("member.joined"))
	assert.False(t, aboutAccount("non_human.key_revoked"))
}
