package postgres

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

// TestDelegatedGrantsEndWithTheirHumansAuthority pins, on the fully
// migrated schema, that the database revokes a delegated grant (ADR-0016,
// kept by ADR-0025 §12) the moment its human's authority changes: the
// human's password, email or status, the non-human identity's status, or
// either account's deletion. The triggers on users do it, so it holds for
// every writer. A migration that swaps or rewrites users.kind must leave
// them firing; this test runs against whatever the migrations leave.
func TestDelegatedGrantsEndWithTheirHumansAuthority(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	require.NoError(t, Migrate(dsn))
	project := fmt.Sprintf("delegated-revocation-%d", time.Now().UnixNano())
	repo, err := New(ctx, Config{DSN: dsn, MaxConns: 2, ConnTimeout: 5 * time.Second, ProjectID: project})
	require.NoError(t, err)
	defer repo.Close()
	seedProject(ctx, t, repo, project)
	raw, err := pgx.Connect(ctx, dsn)
	require.NoError(t, err)
	defer func() { _ = raw.Close(ctx) }()
	_, err = raw.Exec(ctx, `SELECT set_config('app.current_project_id',$1,false)`, project)
	require.NoError(t, err)

	for _, trigger := range []string{"non_human_identity_delegation_user_update", "non_human_identity_delegation_user_delete"} {
		var enabled string
		require.NoError(t, raw.QueryRow(ctx, `SELECT tgenabled::text FROM pg_trigger WHERE tgrelid='users'::regclass AND tgname=$1`, trigger).Scan(&enabled), "trigger %s is gone", trigger)
		require.Equal(t, "O", enabled, "trigger %s is disabled", trigger)
	}
	// A relabel of users.kind is not a change of authority: the owner column
	// every kind check is tied to is what the triggers watch, so neither names
	// kind, and a later swap of that column cannot drop them.
	rows, err := raw.Query(ctx, `SELECT tgname, pg_get_triggerdef(oid) FROM pg_trigger WHERE tgrelid='users'::regclass AND NOT tgisinternal AND tgname LIKE '%non\_human\_identity%'`)
	require.NoError(t, err)
	watched := 0
	for rows.Next() {
		var name, definition string
		require.NoError(t, rows.Scan(&name, &definition))
		require.NotContains(t, definition, "kind", "trigger %s watches users.kind", name)
		watched++
	}
	require.NoError(t, rows.Err())
	rows.Close()
	require.NotZero(t, watched)

	client := &service.OAuthClient{ID: "delegated-client", Kind: service.OAuthClientNativePublic, Revision: 1, ConsentRevision: 1, CreatedAt: 1, UpdatedAt: 1, Registration: service.OAuthClientRegistration{Name: "Example desktop", RedirectURIs: []string{"http://127.0.0.1/callback"}, Resources: []service.OAuthResourceBounds{{Resource: "urn:example:files", Product: "files", Scopes: []string{"read"}}}, GrantTypes: []string{service.OAuthGrantAuthorizationCode}}}
	require.NoError(t, repo.CreateOAuthClient(ctx, client))

	now := time.Now()
	newPair := func(t *testing.T, label string) (human, identity string) {
		t.Helper()
		human, err := repo.CreateUser(ctx, &service.User{Email: label + "@example.test", Status: service.StatusActive, Kind: service.UserKindHuman, PasswordHash: "hash-1", CreatedAt: now, UpdatedAt: now})
		require.NoError(t, err)
		identity, err = repo.CreateUser(ctx, &service.User{Name: "Build runner", Status: service.StatusActive, Kind: service.UserKindNonHuman, OwnerUserID: human, CreatedAt: now, UpdatedAt: now})
		require.NoError(t, err)
		return human, identity
	}
	grant := func(t *testing.T, id, human, identity string) {
		t.Helper()
		request := &service.NonHumanIdentityAuthorization{ID: id, ClientID: client.ID, ClientRevision: 1, RedirectURI: client.Registration.RedirectURIs[0], Resource: "urn:example:files", Product: "files", Scopes: []string{"read"}, Challenge: strings.Repeat("a", 43), Decision: service.NonHumanIdentityAuthorizationPending, Revision: 1, CreatedAtMs: 1, ExpiresAtMs: now.Add(time.Hour).UnixMilli()}
		require.NoError(t, repo.CreateNonHumanIdentityAuthorization(ctx, request))
		// Owned as the store writes a grant: the record and the columns it is
		// found by name the same human and identity.
		_, err := raw.Exec(ctx, `UPDATE non_human_identity_authorizations SET owner_id=$2,non_human_identity_id=$3,
			data_json=jsonb_set(jsonb_set(data_json,'{OwnerID}',to_jsonb($2::TEXT)),'{NonHumanIdentityID}',to_jsonb($3::TEXT)) WHERE project_id=$1 AND id=$4`, project, human, identity, id)
		require.NoError(t, err)
	}
	revoked := func(t *testing.T, id string) bool {
		t.Helper()
		var at int64
		require.NoError(t, raw.QueryRow(ctx, `SELECT revoked_at_ms FROM non_human_identity_authorizations WHERE project_id=$1 AND id=$2`, project, id).Scan(&at))
		return at != 0
	}

	for _, tc := range []struct {
		name     string
		identity bool
		fields   map[string]any
	}{
		{"human_password", false, map[string]any{"password_hash": "hash-2"}},
		{"human_email", false, map[string]any{"email": "moved@example.test"}},
		{"human_status", false, map[string]any{"status": service.StatusDeactivated}},
		{"identity_status", true, map[string]any{"status": service.StatusDeactivated}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			human, identity := newPair(t, tc.name)
			id := "grant-" + tc.name
			grant(t, id, human, identity)
			target := human
			if tc.identity {
				target = identity
			}
			require.NoError(t, repo.UpdateUser(ctx, target, tc.fields))
			require.True(t, revoked(t, id), "a delegated grant outlived a change to %s", tc.name)
		})
	}

	t.Run("human_deleted", func(t *testing.T) {
		human, identity := newPair(t, "deleted")
		grant(t, "grant-deleted", human, identity)
		require.NoError(t, repo.DeleteUser(ctx, human))
		require.True(t, revoked(t, "grant-deleted"))
	})

	t.Run("unrelated_change_keeps_the_grant", func(t *testing.T) {
		human, identity := newPair(t, "renamed")
		grant(t, "grant-renamed", human, identity)
		require.NoError(t, repo.UpdateUser(ctx, identity, map[string]any{"name": "Renamed runner"}))
		require.False(t, revoked(t, "grant-renamed"), "renaming the identity revoked its grant")
	})
}
