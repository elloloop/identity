package app

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// guideCounts finds the statement of the upgrade guide that counts invitations.
var guideCounts = regexp.MustCompile("```sql\n(SELECT count\\(\\*\\) FROM user_invitations [^;]*);\n```")

// TestTheGuideCountsTheInvitationsThatEnd holds the upgrade guide to the server: the invitations its statement counts
// before the upgrade are those the server refuses afterwards, as nobody of the project sent them.
func TestTheGuideCountsTheInvitationsThatEnd(t *testing.T) {
	t.Parallel()
	guide, err := os.ReadFile("../../docs/UPGRADE.md")
	require.NoError(t, err)
	statement := guideCounts.FindStringSubmatch(string(guide))
	require.NotNil(t, statement, "the guide has the statement")

	w := newAreasWorld(t, map[string]string{"one": `{"access":{"mode":"invite"}}`, "two": `{}`})
	soon, before := hostTime.Add(time.Hour).UnixMilli(), int64(2)
	w.person(t, "one", "admin", "admin@acme.example")
	_, err = w.db.Exec(w.in(t, "one"), `UPDATE users SET role = 'admin' WHERE project_id = 'one' AND id = 'admin'`)
	require.NoError(t, err)

	all := map[string]struct {
		by                string
		expires, accepted int64
		reason            refusal.Reason
	}{
		"by-an-admin":           {by: "admin", expires: soon},
		"by-nobody":             {by: "", expires: soon},
		"by-the-console":        {by: "console-owner", expires: soon, reason: refusal.InvitationInviterGone},
		"by-the-console-too":    {by: "console-admin", expires: soon, reason: refusal.InvitationInviterGone},
		"by-the-console-before": {by: "console-owner", expires: before, reason: refusal.InvitationExpired},
		"by-the-console-used":   {by: "console-owner", expires: soon, accepted: before, reason: refusal.InvitationNotOpen},
	}
	for id, invited := range all {
		w.person(t, "one", id, id+"@acme.example")
		ctx := w.in(t, "one")
		_, err := w.db.Exec(ctx, `UPDATE users SET status = 'invited' WHERE project_id = 'one' AND id = $1`, id)
		require.NoError(t, err)
		digest := sha256.Sum256([]byte(id))
		kept, err := store.NewUserInvitations(w.db).Put(ctx, store.UserInvitation{
			ID: id, ProjectID: "one", TokenHash: hex.EncodeToString(digest[:]), Email: id + "@acme.example", UserID: id,
			InvitedBy: invited.by, Role: identity.RoleMember, ExpiresAtMs: invited.expires, AcceptedAtMs: invited.accepted, CreatedAtMs: 1,
		})
		require.NoError(t, err)
		require.True(t, kept)
	}

	for project, open := range map[string]int{"one": 2, "two": 0} {
		var counted int
		require.NoError(t, w.db.QueryRow(w.in(t, project), strings.ReplaceAll(statement[1], "<project>", project)).Scan(&counted))
		assert.Equal(t, open, counted, project)
	}
	for id, invited := range all {
		ctx := identity.WithCaller(w.in(t, "one"), identity.Caller{ProjectID: "one", Network: "192.0.2.1"})
		_, err := w.member.AcceptInvitation(ctx, id, "Correct horse battery staple 7!", "Alice")
		if invited.reason == "" {
			require.NoError(t, err, id)
			continue
		}
		peopleRefused(t, err, connect.CodeFailedPrecondition, invited.reason)
	}
}
