package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// mergesTables is every table that a merge moves by Merges and AppPasswords, with the columns that go on naming the
// account that is gone: what they say was so then, or ended with it.
var mergesTables = map[string][]string{
	"app_passwords":                        nil,
	"credentials_under_tenant":             nil,
	"group_memberships":                    nil,
	"guardian_deletion_receipts":           nil,
	"guardian_edges":                       nil,
	"guardian_invitations":                 nil,
	"identity_verifications":               nil,
	"managed_help_notices":                 nil,
	"non_human_identity_authorizations":    {"owner_id"},
	"non_human_identity_creation_receipts": {"caller_id", "owner_id"},
	"oidc_authorizations":                  {"user_id"},
	"oidc_consents":                        nil,
	"parental_consents":                    nil,
	"passkey_challenges":                   nil,
	"platform_admin_grants":                nil,
	"project_members":                      nil,
	"project_owner_admissions":             nil,
	"proof_attempts":                       {"user_id"},
	"qr_login_sessions":                    {"user_id"},
	"sign_in_connections":                  {"tried_by"},
	"tenant_invitations":                   nil,
	"tenant_member_removals":               nil,
	"tenant_memberships":                   nil,
	"tenant_rules":                         nil,
	"user_invitations":                     nil,
}

// mergesPeople is the account that goes, the one that stays, a child of both and a guardian of the first.
type mergesPeople struct{ from, to, child, parent string }

// mergesKept returns every row of mergesTables in the project of ctx, as JSON.
func mergesKept(ctx context.Context, t *testing.T, db *store.DB) map[string][]string {
	t.Helper()
	kept := make(map[string][]string, len(mergesTables))
	for table := range mergesTables {
		kept[table] = mergesRows(ctx, t, db, `SELECT to_jsonb(t)::text FROM `+table+` AS t WHERE t.project_id = $1`)
	}
	return kept
}

// mergesFill names the accounts in every table that takes an account of another project, and in one row of each where a
// key allows one, both of them. It returns the companies the account that goes is in and the other is not.
func mergesFill(ctx context.Context, t *testing.T, db *store.DB, who mergesPeople) []string {
	t.Helper()
	acme, beta := placesCompany(ctx, t, db, "acme"), placesCompany(ctx, t, db, "beta")

	placesAdd(ctx, t, db, placesRow(ctx, acme, who.from, mergesBy), placesRow(ctx, beta, who.to, mergesBy))
	adminExec(ctx, t, db, `
		INSERT INTO tenant_member_removals (project_id, tenant_id, user_id, removed_at_ms)
		VALUES ($1, $2, $3, 1), ($1, $2, $4, 2)`, beta, who.from, who.to)
	ruleSave(ctx, t, db, ruleRow(ctx, acme, func(r *identity.TenantRule) { r.BreakGlassUserIDs = []string{who.from, who.to} }), 0)
	connectionAdd(ctx, t, db, connectionRow(ctx, acme, func(c *identity.SignInConnection) {
		c.TriedBy, c.TrierUserID = who.from, who.from
	}))

	setsUp := func(userID string) func(*identity.TenantInvitation) {
		return func(row *identity.TenantInvitation) { row.UserID = userID }
	}
	offerPut(ctx, t, db, offerRow(ctx, acme, "carol@acme.example", offerBy(who.from)),
		offerRow(ctx, acme, "from@acme.example", setsUp(who.from)), offerRow(ctx, beta, "to@beta.example", setsUp(who.to)))
	welcome := welcomeTo(ctx, "from@acme.example", "digest")
	welcome.UserID, welcome.InvitedBy = who.from, who.from
	welcomePut(ctx, t, db, welcome)

	registrationClients(ctx, t, db, "both", "one")
	consentPut(ctx, t, db, who.from, "one", 1, "openid")
	consentPut(ctx, t, db, who.from, "both", 1, "openid", "email")
	consentPut(ctx, t, db, who.to, "both", 2, "openid")
	mergesApproval(ctx, t, db, "live", who.from, 0)
	receiptKept(ctx, t, store.NewNonHumanReceipts(db), receiptOf(ctx, who.from, "asked"), receiptOf(ctx, who.to, "asked"))

	mergesTie(ctx, t, db, who.from, who.child, 1)
	mergesTie(ctx, t, db, who.to, who.child, 2)
	mergesTie(ctx, t, db, who.parent, who.from, 3)
	adminExec(ctx, t, db, `
		INSERT INTO guardian_deletion_receipts (project_id, guardian_user_id, child_user_id, completed_at_ms)
		VALUES ($1, $2, 'gone', 1), ($1, $3, 'gone', 2)`, who.from, who.to)
	adminExec(ctx, t, db, `
		INSERT INTO parental_consents (id, project_id, child_user_id, consenting_user_id, granted_at_ms, revoked_by_user_id)
		VALUES ($2, $1, $3, $4, 1, $4)`, usersID(ctx, "agreed"), who.child, who.from)
	adminExec(ctx, t, db, `
		INSERT INTO identity_verifications (id, project_id, verification_id, user_id, provider, status, created_at_ms, updated_at_ms)
		VALUES ($2, $1, $2, $3, 'papers', 'approved', 1, 1)`, usersID(ctx, "checked"), who.from)

	adminExec(ctx, t, db, `
		INSERT INTO project_members (project_id, user_id, role, created_at_ms) VALUES ($1, $2, 'owner', 1), ($1, $3, 'admin', 2)`,
		who.from, who.to)
	adminExec(ctx, t, db, `
		INSERT INTO platform_admin_grants (project_id, user_id, granted_by, created_at_ms)
		VALUES ($1, $2, 'carol', 1), ($1, $3, 'carol', 2)`, who.from, who.to)
	adminExec(ctx, t, db, `
		INSERT INTO project_owner_admissions (id, project_id, method, email, user_id, invitation_id, expires_at_ms, created_at_ms)
		VALUES ($2, $1, 'invitation', 'owner@acme.example', $3, 'invitation', 9000, 1)`, usersID(ctx, "admitted"), who.from)
	groupsAdd(ctx, t, db, []string{"one"}, who.from)
	groupsAdd(ctx, t, db, []string{"both"}, who.from, who.to)

	theirs := func(a *identity.ProofAttempt) { a.UserID = who.from }
	begunAdd(ctx, t, db, theirs)
	begunAdd(ctx, t, db, theirs, begunUsed)
	challengeAdded(ctx, t, db, func(c *store.PasskeyChallenge) { c.UserID = who.from })
	qrAdd(ctx, t, db, "shown", func(row *store.QRLoginRow) { row.UserID, row.Status = who.from, "approved" })
	requestAdd(ctx, t, db, requestApp(ctx, t, db), requestApproved("code"), func(row *store.OIDCRequest) { row.UserID = who.from })
	require.NoError(t, store.Insert(ctx, db, "managed_help_notices", helpNotice(ctx, acme, who.from, "told", 1)))
	return []string{acme}
}

func TestMergeRowsMoveTogether(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	second := storetest.Project(t, db)
	project := identity.ProjectOf(ctx).ID
	who := mergesPeople{
		usersAdd(ctx, t, db, "from", mailIssued("from@mail.example")), usersAdd(ctx, t, db, "to"),
		usersAdd(ctx, t, db, "child"), usersAdd(ctx, t, db, "parent"),
	}

	companies := mergesFill(ctx, t, db, who)
	mergesAsk(ctx, t, db, "asks", who.child, who.from, "")
	mergesAsk(ctx, t, db, "was asked", who.child, who.to, who.from)
	mergesAsk(ctx, t, db, "asked for", who.from, who.parent, "")
	mails := namesAdd(ctx, t, db, usersNamed(ctx, who.from, identity.KindEmail, "from@example.com"))
	mailAdd(ctx, t, db, movedPassword(ctx, who.from, mails[0], "Phone", 0), movedPassword(ctx, who.from, "", "Laptop", 0))
	require.NoError(t, store.Insert(ctx, db, "credentials_under_tenant", identity.CredentialUnderTenant{
		ProjectID: project, UserID: who.from, Kind: "identifier", CredentialID: mails[0], TenantID: companies[0], AddedAtMs: 1,
	}, identity.CredentialUnderTenant{
		ProjectID: project, UserID: who.from, Kind: "authenticator", TenantID: companies[0], AddedAtMs: 1,
	}))
	mergesFill(second, t, db, who)

	merges, passwords := store.NewMerges(db), store.NewAppPasswords(db)
	// steps is what a merge has Merges do, in its order, for the accounts of one project.
	steps := func(projectID string, atMs int64) []func(context.Context) error {
		return []func(context.Context) error{
			func(ctx context.Context) error { return merges.MoveMarks(ctx, projectID, who.from, who.to) },
			func(ctx context.Context) error { return merges.MoveStepMarks(ctx, projectID, who.from, who.to) },
			func(ctx context.Context) error { return merges.MoveCompanyRecords(ctx, projectID, who.from, who.to) },
			func(ctx context.Context) error { return merges.MoveInvitations(ctx, projectID, who.from, who.to) },
			func(ctx context.Context) error { return merges.MoveConsents(ctx, projectID, who.from, who.to) },
			func(ctx context.Context) error { return merges.MoveFamily(ctx, projectID, who.from, who.to) },
			func(ctx context.Context) error { return merges.MoveProjectRoles(ctx, projectID, who.from, who.to) },
			func(ctx context.Context) error {
				return merges.MovePlaces(ctx, projectID, who.from, who.to, companies, atMs)
			},
			func(ctx context.Context) error { return merges.MoveNonHumanRecords(ctx, projectID, who.from) },
			func(ctx context.Context) error { return merges.EndOpen(ctx, projectID, who.from, atMs) },
		}
	}
	whole := func(atMs int64) []func(context.Context) error {
		return slices.Insert(steps(project, atMs), 2,
			func(ctx context.Context) error {
				_, err := passwords.EndIssued(ctx, who.from, atMs)
				return err
			},
			func(ctx context.Context) error { return passwords.Move(ctx, who.from, who.to) })
	}
	run := func(all []func(context.Context) error) error {
		return db.InTx(ctx, func(ctx context.Context) error {
			for n, step := range all {
				if err := step(ctx); err != nil {
					return fmt.Errorf("step %d: %w", n, err)
				}
			}
			return nil
		})
	}

	guarded, err := merges.Guarded(ctx, project, who.from, who.to)
	require.NoError(t, err)
	assert.False(t, guarded, "a child of both and a guardian of one make neither the guardian of the other")

	before, elsewhere := mergesKept(ctx, t, db), mergesKept(second, t, db)
	for table, rows := range before {
		require.Contains(t, strings.Join(rows, "\n"), `"from"`, "%s names the account that goes", table)
	}

	stop := errors.New("stop")
	require.ErrorIs(t, run(append(whole(mergesAt), func(context.Context) error { return stop })), stop)
	assert.Equal(t, before, mergesKept(ctx, t, db), "a merge that ends in an error")

	for n, step := range steps(identity.ProjectOf(second).ID, mergesAt) {
		require.ErrorIs(t, step(ctx), store.ErrOtherProject, "step %d", n)
	}
	_, err = merges.Guarded(ctx, identity.ProjectOf(second).ID, who.from, who.to)
	require.ErrorIs(t, err, store.ErrOtherProject)
	assert.Equal(t, before, mergesKept(ctx, t, db), "asked with the id of another project")
	assert.Equal(t, elsewhere, mergesKept(second, t, db), "asked with the id of another project")

	require.NoError(t, run(whole(mergesAt)))
	after := mergesKept(ctx, t, db)
	for table, history := range mergesTables {
		for _, row := range after[table] {
			var columns map[string]any
			require.NoError(t, json.Unmarshal([]byte(row), &columns), table)
			for column, value := range columns {
				list, _ := value.([]any)
				names := value == "from" || slices.Contains(list, any("from"))
				assert.False(t, names && !slices.Contains(history, column), "%s.%s names the account that is gone", table, column)
			}
		}
	}
	assert.Equal(t, elsewhere, mergesKept(second, t, db), "the same accounts in another project")

	// The marks of the steps only move with an authenticator, and there is none left to move.
	again := whole(mergesAt + 1)
	require.NoError(t, run(slices.Delete(again, 1, 2)))
	assert.Equal(t, after, mergesKept(ctx, t, db), "a second time")
}
