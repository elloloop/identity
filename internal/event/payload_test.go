package event

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/events"
)

// newsBuiltBefore returns the payload that an event had in every version before this one: what package events says.
func newsBuiltBefore(t *testing.T, e events.Event) []byte {
	t.Helper()
	payload, err := json.Marshal(e)
	require.NoError(t, err)
	return payload
}

// newsSent is what a listener got.
type newsSent struct {
	body               []byte
	eventID, signature string
	contentType        string
}

// newsPost sends a payload to a listener with the given secret, and returns what it got.
func newsPost(ctx context.Context, t *testing.T, eventID, secret string, body []byte) newsSent {
	t.Helper()
	got := make(chan newsSent, 1)
	listener := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		assert.NoError(t, err)
		got <- newsSent{
			body: body, eventID: r.Header.Get(events.EventIDHeader), signature: r.Header.Get(events.SignatureHeader),
			contentType: r.Header.Get("Content-Type"),
		}
	}))
	defer listener.Close()
	require.NoError(t, events.NewHTTPSender(listener.Client()).Deliver(ctx,
		&events.Delivery{EventID: eventID, Payload: body}, events.Subscription{URL: listener.URL, Secret: secret}))
	return <-got
}

func TestListenersReadWhatTheyReadBefore(t *testing.T) {
	t.Parallel()

	t.Run("an event about an account", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		ctx = newsWays(ctx, identity.ProjectWays{AddressInTokens: true})
		project := identity.ProjectOf(ctx).ID
		storetest.Accounts(ctx, t, db, 3)
		alice, bob, gone := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2), storetest.AccountID(ctx, 3)
		newsMain(ctx, t, db, 1, "alice@acme.example")
		robot := newsRobot(ctx, t, db, "Build robot", alice)
		_, err := db.Exec(ctx, `UPDATE users SET merged_into_user_id = $3 WHERE project_id = $1 AND id = $2`, project, gone, alice)
		require.NoError(t, err)
		_, err = db.Exec(ctx, `UPDATE users SET pending_owner_user_id = $3 WHERE project_id = $1 AND id = $2`, project, robot, bob)
		require.NoError(t, err)
		_, err = db.Exec(ctx, `UPDATE users SET status = 'deactivated' WHERE project_id = $1 AND id = $2`, project, bob)
		require.NoError(t, err)
		newsListener(ctx, t, db, "all")

		person := events.User{ID: alice, Email: "alice@acme.example", EmailVerified: true, Name: "Person 1", Status: "active"}
		cases := []struct {
			name string
			kind events.EventType
			user events.User
		}{
			{"a new account", events.EventUserCreated, person},
			{"one that changed", events.EventUserUpdated, person},
			{"one without an address that was switched off", events.EventUserDeactivated, events.User{ID: bob, Name: "Person 2", Status: "deactivated"}},
			{"one that is deleted", events.EventUserDeleted, person},
			{"one that went into another", events.EventUserMerged, events.User{ID: gone, Name: "Person 3", Status: "active", MergedIntoUserID: alice}},
			{"a non-human identity", events.EventUserUpdated, events.User{
				ID: robot, Name: "Build robot", Status: "active", Kind: "non_human", OwnerUserID: alice, PendingOwnerUserID: bob,
			}},
		}
		for _, c := range cases {
			s, _ := newsService(t, db)
			id := identity.NewID()
			before := newsBuiltBefore(t, events.Event{
				ID: id, Type: c.kind, ProjectID: project, TenantID: "acme", OccurredAt: time.UnixMilli(newsNow).UTC(), User: c.user,
			})
			require.NoError(t, newsWrite(ctx, s, identity.Event{
				ID: id, Type: string(c.kind), TenantID: "acme", UserID: c.user.ID, MergedIntoUserID: c.user.MergedIntoUserID,
			}), c.name)
			var now []byte
			for _, row := range newsWaiting(ctx, t, db) {
				if row.EventID == id {
					now = row.Payload
				}
			}
			require.NotNil(t, now, c.name)

			had, has := newsPayload(t, before), newsPayload(t, now)
			for field, value := range had {
				assert.Equal(t, value, has[field], "%s: %s", c.name, field)
			}

			for _, body := range [][]byte{before, now} {
				got := newsPost(ctx, t, id, "a secret", body)
				assert.Equal(t, body, got.body, c.name)
				assert.Equal(t, []string{id, "application/json"}, []string{got.eventID, got.contentType}, c.name)
				assert.True(t, events.VerifySignature("a secret", got.body, got.signature), c.name)
				assert.False(t, events.VerifySignature("another", got.body, got.signature), c.name)
			}
		}
	})

	t.Run("the examples show every other type as it is sent", func(t *testing.T) {
		t.Parallel()
		file, err := os.ReadFile("testdata/payloads.json")
		require.NoError(t, err)
		var examples []json.RawMessage
		require.NoError(t, json.Unmarshal(file, &examples))
		var types []string
		for _, example := range examples {
			var e payload
			decoder := json.NewDecoder(bytes.NewReader(example))
			decoder.DisallowUnknownFields()
			require.NoError(t, decoder.Decode(&e), "%s", example)
			types = append(types, e.Type)

			var user *store.EventUser
			if aboutAccount(e.Type) {
				require.NotNil(t, e.User, e.Type)
				user = &store.EventUser{
					ID: e.User.ID, Email: e.User.Email, EmailVerified: e.User.EmailVerified, Name: e.User.Name, Status: e.User.Status,
					MergedIntoUserID: e.User.MergedIntoUserID,
				}
			}
			sent, err := json.Marshal(payloadOf(e.Event, user, true))
			require.NoError(t, err)
			assert.JSONEq(t, string(example), string(sent))
		}
		assert.ElementsMatch(t, identity.EventTypes, types)
	})
}
