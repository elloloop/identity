package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// Merges moves what names one account to another account of the same person, where the store of the table has no
// method of its own for it. Every method joins the transaction of the merge, which holds the rows of both accounts and
// of every company the one that goes is in, so nothing it moves changes under it. Each method takes the tables of one
// group in one statement.
//
// from is always the account that goes, and to the one that stays.
type Merges struct{ db *DB }

// NewMerges returns the store of db.
func NewMerges(db *DB) *Merges { return &Merges{db: db} }

// move runs one statement of a merge in projectID. That has to be the project the caller acts in: some of these tables
// have no row security, and there a statement that names another project would change its people.
func (m *Merges) move(ctx context.Context, projectID, sql string, args ...any) error {
	if projectID != identity.ProjectOf(ctx).ID {
		return ErrOtherProject
	}
	_, err := m.db.Exec(ctx, sql, append([]any{projectID}, args...)...)
	return err
}

// Guarded says whether one of two accounts is a guardian of the other. It runs in a statement of its own after both are
// locked: a statement that waits for a lock still answers from what it saw before it waited.
func (m *Merges) Guarded(ctx context.Context, projectID, from, to string) (bool, error) {
	if projectID != identity.ProjectOf(ctx).ID {
		return false, ErrOtherProject
	}
	found, err := one[bool](ctx, m.db, `
		SELECT EXISTS (
			SELECT 1 FROM guardian_edges
			WHERE project_id = $1
				AND (guardian_user_id = $2 AND child_user_id = $3 OR guardian_user_id = $3 AND child_user_id = $2)
		)`, projectID, from, to)
	if err != nil {
		return false, err
	}
	return *found, nil
}

// MoveMarks moves the marks on addresses, numbers and accounts at providers that count as a company's way. The things
// themselves keep their ids when they move, so what a company's way was stays one. It runs before
// CredentialsUnderTenant.DeleteOf, which takes the marks that are left.
func (m *Merges) MoveMarks(ctx context.Context, projectID, from, to string) error {
	return m.move(ctx, projectID, `
		UPDATE credentials_under_tenant SET user_id = $3
		WHERE project_id = $1 AND user_id = $2 AND kind = 'identifier'`, from, to)
}

// MoveStepMarks moves the marks on an authenticator and its recovery codes that count as a company's way, once those
// two have moved. It runs before CredentialsUnderTenant.DeleteOf, as MoveMarks does.
//
// A mark the account that stays had goes first. It can still have one on recovery codes that outlived the authenticator
// they came with, and it would make what has moved count as the way of that company.
func (m *Merges) MoveStepMarks(ctx context.Context, projectID, from, to string) error {
	if err := m.move(ctx, projectID, `
		DELETE FROM credentials_under_tenant
		WHERE project_id = $1 AND user_id = $2 AND kind IN ('authenticator', 'recovery_codes')`, to); err != nil {
		return err
	}
	return m.move(ctx, projectID, `
		UPDATE credentials_under_tenant SET user_id = $3
		WHERE project_id = $1 AND user_id = $2 AND kind IN ('authenticator', 'recovery_codes')`, from, to)
}

// EndOpen ends what was begun for an account and not finished: a proof, a passkey being made, a sign-in shown as a
// picture to scan and a sign-in on its way to another app. It deletes, too, what was kept so that its holder is not
// told one thing twice. A proof that was used stays, as the merge itself is answered again by it.
func (m *Merges) EndOpen(ctx context.Context, projectID, from string, atMs int64) error {
	// Whoever finishes one of these at this moment holds its row and waits for the account, which the merge has. Waiting
	// for the row here would leave the two waiting for each other, so it is left out. They get the account once the merge
	// is over, find it merged, and refuse.
	return m.move(ctx, projectID, `
		WITH proofs AS (
			SELECT id FROM proof_attempts
			WHERE project_id = $1 AND user_id = $2 AND used_at_ms = 0 FOR UPDATE SKIP LOCKED
		), challenges AS (
			SELECT id FROM passkey_challenges
			WHERE project_id = $1 AND user_id = $2 AND user_id <> '' FOR UPDATE SKIP LOCKED
		), scans AS (
			SELECT id FROM qr_login_sessions
			WHERE project_id = $1 AND user_id = $2 AND user_id <> '' AND status IN ('pending', 'approved')
			FOR UPDATE SKIP LOCKED
		), requests AS (
			SELECT id FROM oidc_authorizations
			WHERE project_id = $1 AND user_id = $2 AND user_id <> '' AND revoked_at_ms = 0 FOR UPDATE SKIP LOCKED
		), proofs_gone AS (
			DELETE FROM proof_attempts WHERE project_id = $1 AND id IN (SELECT id FROM proofs)
		), challenges_gone AS (
			DELETE FROM passkey_challenges WHERE project_id = $1 AND id IN (SELECT id FROM challenges)
		), scans_ended AS (
			UPDATE qr_login_sessions SET status = 'expired', updated_at_ms = $3
			WHERE project_id = $1 AND id IN (SELECT id FROM scans)
		), requests_ended AS (
			UPDATE oidc_authorizations SET revoked_at_ms = $3, revision = revision + 1
			WHERE project_id = $1 AND id IN (SELECT id FROM requests)
		)
		DELETE FROM managed_help_notices WHERE project_id = $1 AND user_id = $2`, from, atMs)
}

// MovePlaces gives the other account the places of an account in the companies named, where it has none itself. Each
// place keeps its id, its address, its role, its state and its end.
func (m *Merges) MovePlaces(ctx context.Context, projectID, from, to string, tenantIDs []string, atMs int64) error {
	if len(tenantIDs) == 0 {
		return nil
	}
	return m.move(ctx, projectID, `
		UPDATE tenant_memberships SET user_id = $3, updated_at_ms = $5
		WHERE project_id = $1 AND user_id = $2 AND tenant_id = ANY($4)`, from, to, tenantIDs, atMs)
}

// MoveCompanyRecords gives the other account what companies wrote of a person outside their place: that they were
// removed, and whether only an admin lets them in again, that they may come in past the rule, and whose try turned a
// sign-in on.
// Whom a directory says they are is moved by DirectoryPeople.MoveAccount.
func (m *Merges) MoveCompanyRecords(ctx context.Context, projectID, from, to string) error {
	// The version of a rule and who changed it stay, as nobody changed the rule. So does tried_by: it says who it was then.
	return m.move(ctx, projectID, `
		WITH removals AS (
			DELETE FROM tenant_member_removals WHERE project_id = $1 AND user_id = $2
			RETURNING tenant_id, removed_at_ms, needs_admin
		), removals_moved AS (
			INSERT INTO tenant_member_removals AS kept (project_id, tenant_id, user_id, removed_at_ms, needs_admin)
			SELECT $1, tenant_id, $3, removed_at_ms, needs_admin FROM removals
			ON CONFLICT (project_id, tenant_id, user_id) DO UPDATE
			SET removed_at_ms = GREATEST(kept.removed_at_ms, EXCLUDED.removed_at_ms),
				needs_admin = kept.needs_admin OR EXCLUDED.needs_admin
		), rules AS (
			UPDATE tenant_rules
			SET break_glass_user_ids = array_append(array_remove(array_remove(break_glass_user_ids, $2), $3), $3)
			WHERE project_id = $1 AND $2 = ANY(break_glass_user_ids)
		)
		UPDATE sign_in_connections SET trier_user_id = $3 WHERE project_id = $1 AND trier_user_id = $2`, from, to)
}

// NeedingAdmin returns the companies that one of some accounts left, or was taken out of, in a way that only an admin
// undoes, and that did not let them in anew since. They come in the order of their ids.
func (m *Merges) NeedingAdmin(ctx context.Context, projectID string, userIDs ...string) ([]string, error) {
	return all[string](ctx, m.db, `
		SELECT DISTINCT tenant_id FROM tenant_member_removals
		WHERE project_id = $1 AND user_id = ANY($2) AND needs_admin ORDER BY tenant_id`, projectID, userIDs)
}

// MoveInvitations makes the invitations an account sent, and those that are for it, the other's.
func (m *Merges) MoveInvitations(ctx context.Context, projectID, from, to string) error {
	// One that ended keeps who sent it then. An open one asks, when it is accepted, whether its sender may still invite, and
	// a merged account may not. An account has one open link or code to set it up: where both have one, the one of the
	// account that stays goes on.
	return m.move(ctx, projectID, `
		WITH to_companies AS (
			UPDATE tenant_invitations AS i
			SET invited_by = CASE WHEN i.invited_by = $2 THEN $3 ELSE i.invited_by END,
				user_id = CASE WHEN i.user_id = $2 THEN $3 ELSE i.user_id END,
				status = CASE WHEN i.user_id = $2 AND EXISTS (
					SELECT 1 FROM tenant_invitations AS kept
					WHERE kept.project_id = $1 AND kept.user_id = $3 AND kept.user_id <> '' AND kept.status = 'pending'
				) THEN 'revoked' ELSE i.status END
			WHERE i.project_id = $1 AND i.status = 'pending' AND (i.invited_by = $2 OR i.user_id = $2 AND i.user_id <> '')
		)
		UPDATE user_invitations
		SET invited_by = CASE WHEN invited_by = $2 THEN $3 ELSE invited_by END,
			user_id = CASE WHEN user_id = $2 THEN $3 ELSE user_id END
		WHERE project_id = $1 AND accepted_at_ms = 0 AND $2 IN (invited_by, user_id)`, from, to)
}

// MoveConsents gives the other account what a person let other apps do. Where both allowed one app something, the app
// may do what either allowed.
func (m *Merges) MoveConsents(ctx context.Context, projectID, from, to string) error {
	// The older revision stays, so an app that changed since asks again.
	return m.move(ctx, projectID, `
		WITH given AS (
			DELETE FROM oidc_consents WHERE project_id = $1 AND user_id = $2
			RETURNING client_id, client_revision, scopes, granted_at_ms
		)
		INSERT INTO oidc_consents AS kept (project_id, user_id, client_id, client_revision, scopes, granted_at_ms)
		SELECT $1, $3, client_id, client_revision, scopes, granted_at_ms FROM given
		ON CONFLICT (project_id, user_id, client_id) DO UPDATE
		SET client_revision = LEAST(kept.client_revision, EXCLUDED.client_revision),
			scopes = (
				SELECT COALESCE(jsonb_agg(s.scope ORDER BY s.place), '[]')
				FROM (
					SELECT scope, min(place) AS place
					FROM jsonb_array_elements(kept.scopes || EXCLUDED.scopes) WITH ORDINALITY AS both_lists (scope, place)
					GROUP BY scope
				) AS s
			),
			granted_at_ms = GREATEST(kept.granted_at_ms, EXCLUDED.granted_at_ms)`, from, to)
}

// MoveNonHumanRecords settles what is kept of non-human identities under a person's name, beside whose they are
// (NonHumanAccounts.MoveOwner) and who added their keys (NonHumanKeys.MoveAdder).
func (m *Merges) MoveNonHumanRecords(ctx context.Context, projectID, from string) error {
	// A receipt answers the same caller's repeat, and that caller is gone.
	return m.move(ctx, projectID, `
		UPDATE non_human_identity_creation_receipts SET invalidated = true
		WHERE project_id = $1 AND (caller_id = $2 OR owner_id = $2)`, from)
}

// MoveFamily gives the other account the children and guardians of an account, whom it asked to be a guardian too, what a
// guardian agreed to, and what was checked about the person. Who took a consent back moves with it: ParentalConsents.PutOut
// tells by it whether somebody left a child or was put out. Whoever was asked to look after the account itself is asked no
// more: nobody manages an account that is merged.
func (m *Merges) MoveFamily(ctx context.Context, projectID, from, to string) error {
	// A tie moves by UPDATE of the id in it: the database ends what a child let non-human identities do whenever a tie is
	// deleted. Only a tie the other account has too is deleted, as a pair has one row.
	return m.move(ctx, projectID, `
		WITH doubled AS (
			DELETE FROM guardian_edges AS gone USING guardian_edges AS kept
			WHERE gone.project_id = $1 AND kept.project_id = $1
				AND (gone.guardian_user_id = $2 AND kept.guardian_user_id = $3 AND kept.child_user_id = gone.child_user_id
					OR gone.child_user_id = $2 AND kept.child_user_id = $3 AND kept.guardian_user_id = gone.guardian_user_id)
			RETURNING gone.guardian_user_id, gone.child_user_id, gone.created_at_ms,
				kept.guardian_user_id AS kept_guardian_id, kept.child_user_id AS kept_child_id
		), ties_joined AS (
			UPDATE guardian_edges AS kept SET created_at_ms = LEAST(kept.created_at_ms, doubled.created_at_ms)
			FROM doubled
			WHERE kept.project_id = $1 AND kept.guardian_user_id = doubled.kept_guardian_id
				AND kept.child_user_id = doubled.kept_child_id
		), ties_moved AS (
			UPDATE guardian_edges AS e
			SET guardian_user_id = CASE WHEN e.guardian_user_id = $2 THEN $3 ELSE e.guardian_user_id END,
				child_user_id = CASE WHEN e.child_user_id = $2 THEN $3 ELSE e.child_user_id END
			WHERE e.project_id = $1 AND (e.guardian_user_id = $2 OR e.child_user_id = $2)
				AND NOT EXISTS (SELECT 1 FROM doubled
					WHERE doubled.guardian_user_id = e.guardian_user_id AND doubled.child_user_id = e.child_user_id)
		), deletions AS (
			DELETE FROM guardian_deletion_receipts
			WHERE project_id = $1 AND (guardian_user_id = $2 OR child_user_id = $2)
			RETURNING guardian_user_id, child_user_id, completed_at_ms
		), deletions_moved AS (
			INSERT INTO guardian_deletion_receipts AS kept (project_id, guardian_user_id, child_user_id, completed_at_ms)
			SELECT $1, CASE WHEN guardian_user_id = $2 THEN $3 ELSE guardian_user_id END,
				CASE WHEN child_user_id = $2 THEN $3 ELSE child_user_id END, completed_at_ms
			FROM deletions
			ON CONFLICT (project_id, guardian_user_id, child_user_id) DO UPDATE
			SET completed_at_ms = GREATEST(kept.completed_at_ms, EXCLUDED.completed_at_ms)
		), consents AS (
			UPDATE parental_consents
			SET child_user_id = CASE WHEN child_user_id = $2 THEN $3 ELSE child_user_id END,
				consenting_user_id = CASE WHEN consenting_user_id = $2 THEN $3 ELSE consenting_user_id END,
				revoked_by_user_id = CASE WHEN revoked_by_user_id = $2 THEN $3 ELSE revoked_by_user_id END
			WHERE project_id = $1 AND $2 IN (child_user_id, consenting_user_id, revoked_by_user_id)
		), no_longer_asked AS (
			DELETE FROM guardian_invitations WHERE project_id = $1 AND child_user_id = $2
		), asked AS (
			UPDATE guardian_invitations
			SET invited_by_user_id = CASE WHEN invited_by_user_id = $2 THEN $3 ELSE invited_by_user_id END,
				accepted_by_user_id = CASE WHEN accepted_by_user_id = $2 THEN $3 ELSE accepted_by_user_id END
			WHERE project_id = $1 AND child_user_id <> $2 AND (invited_by_user_id = $2 OR accepted_by_user_id = $2)
		)
		UPDATE identity_verifications SET user_id = $3 WHERE project_id = $1 AND user_id = $2`, from, to)
}

// MoveProjectRoles gives the other account what an account may do in the project itself, and the groups it is in. Where
// both have a role the higher one stays. A group may be a company's: only people of the company are in it, so whoever
// calls this moves the places too, and first has Groups.LeaveAll take out the one whose place there gives nothing.
func (m *Merges) MoveProjectRoles(ctx context.Context, projectID, from, to string) error {
	return m.move(ctx, projectID, `
		WITH roles AS (
			DELETE FROM project_members WHERE project_id = $1 AND user_id = $2 RETURNING role, created_at_ms
		), roles_moved AS (
			INSERT INTO project_members AS kept (project_id, user_id, role, created_at_ms)
			SELECT $1, $3, role, created_at_ms FROM roles
			ON CONFLICT (project_id, user_id) DO UPDATE
			SET role = CASE WHEN 'owner' IN (kept.role, EXCLUDED.role) THEN 'owner' ELSE 'admin' END,
				created_at_ms = LEAST(kept.created_at_ms, EXCLUDED.created_at_ms)
		), grants AS (
			DELETE FROM platform_admin_grants WHERE project_id = $1 AND user_id = $2 RETURNING granted_by, created_at_ms
		), grants_moved AS (
			INSERT INTO platform_admin_grants (project_id, user_id, granted_by, created_at_ms)
			SELECT $1, $3, granted_by, created_at_ms FROM grants
			ON CONFLICT (project_id, user_id) DO NOTHING
		), in_groups AS (
			DELETE FROM group_memberships WHERE project_id = $1 AND user_id = $2 RETURNING group_id, created_at_ms
		), in_groups_moved AS (
			INSERT INTO group_memberships (project_id, group_id, user_id, created_at_ms)
			SELECT $1, group_id, $3, created_at_ms FROM in_groups
			ON CONFLICT (project_id, group_id, user_id) DO NOTHING
		)
		UPDATE project_owner_admissions SET user_id = $3 WHERE project_id = $1 AND user_id = $2`, from, to)
}
