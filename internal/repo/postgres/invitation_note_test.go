package postgres

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

// TestInvitationStore_Note: CreateInvitation stores the inviter's note as
// given, every read hands it back (by token, as an open invitation, among the
// tenant's invitations, and from a revoke), and a row written without one, as
// by a server older than migration 0087 or by a managed account's set-up link,
// reads "".
func TestInvitationStore_Note(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping invitation note test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	require.NoError(t, truncateAll(ctx, dsn))
	ms, is, projectID, tenantID, _, _ := newMembershipFixture(ctx, t, dsn)
	people, err := New(ctx, Config{DSN: dsn, MaxConns: 2, ConnTimeout: 5 * time.Second, ProjectID: projectID})
	require.NoError(t, err)
	t.Cleanup(people.Close)
	created := time.Now()
	owner, err := people.CreateUser(ctx, &service.User{Email: "owner@acme.com", Status: service.StatusActive, CreatedAt: created, UpdatedAt: created})
	require.NoError(t, err)
	_, err = ms.UpsertMembership(ctx, &service.TenantMembership{
		ProjectID: projectID, TenantID: tenantID, UserID: owner,
		Source: service.MembershipSourceAdded, Role: service.RoleOwner, Status: service.MembershipStatusActive,
	})
	require.NoError(t, err)

	const note = `Welcome <b>aboard</b> & "see you" at the stand-up, Zoë`
	expires := nowMs() + time.Hour.Milliseconds()
	invite := func(email, tokenHash, note string) string {
		t.Helper()
		id, err := is.CreateInvitation(ctx, &service.TenantInvitation{
			ProjectID: projectID, TenantID: tenantID, Email: email, InvitedBy: owner,
			TokenHash: tokenHash, ExpiresAtMs: expires, Note: note,
		}, unlimitedInvitations)
		require.NoError(t, err)
		return id
	}
	noted := invite("noted@acme.com", "note-with", note)
	invite("plain@acme.com", "note-without", "")

	for tokenHash, want := range map[string]string{"note-with": note, "note-without": ""} {
		got, err := is.GetInvitationByTokenHash(ctx, projectID, tokenHash)
		require.NoError(t, err)
		require.Equal(t, want, got.Note, tokenHash)
		open, err := is.OpenInvitationForToken(ctx, projectID, tokenHash, nowMs())
		require.NoError(t, err)
		require.NotNil(t, open, tokenHash)
		require.Equal(t, want, open.Note, tokenHash)
	}
	open, err := is.OpenInvitationForEmail(ctx, projectID, "noted@acme.com", nowMs())
	require.NoError(t, err)
	require.NotNil(t, open)
	require.Equal(t, note, open.Note)

	listed, err := is.ListInvitationsForTenant(ctx, projectID, tenantID)
	require.NoError(t, err)
	notes := map[string]string{}
	for _, inv := range listed {
		notes[inv.Email] = inv.Note
	}
	require.Equal(t, map[string]string{"noted@acme.com": note, "plain@acme.com": ""}, notes)

	revoked, changed, err := is.RevokeInvitation(ctx, projectID, tenantID, noted)
	require.NoError(t, err)
	require.True(t, changed)
	require.Equal(t, note, revoked.Note, "a revoke keeps the note")

	raw, err := pgx.Connect(ctx, dsn)
	require.NoError(t, err)
	defer func() { _ = raw.Close(ctx) }()
	_, err = raw.Exec(ctx, `
		INSERT INTO tenant_invitations (id, project_id, tenant_id, token_hash, email, invited_by, role, status, expires_at_ms, created_at_ms)
		VALUES ('inv-no-note', $1, $2, 'note-unrecorded', 'older@acme.com', $3, 'member', 'pending', $4, $5)`,
		projectID, tenantID, owner, expires, nowMs())
	require.NoError(t, err)
	older, err := is.GetInvitationByTokenHash(ctx, projectID, "note-unrecorded")
	require.NoError(t, err)
	require.Empty(t, older.Note, "a row written without a note reads as none")
}
