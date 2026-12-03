package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/elloloop/identity/internal/service"
)

// A project's webhook subscriptions and SCIM token (migration 0089). Every
// statement names its project, so no call reads or changes another
// project's rows.
var (
	_ service.WebhookSubscriptionStore = (*ProjectStore)(nil)
	_ service.SCIMTokenStore           = (*ProjectStore)(nil)
)

// webhookSubscriptionLockNamespace serialises the count-then-insert of a
// project's subscriptions, so concurrent creates cannot pass the limit.
const webhookSubscriptionLockNamespace = "project_webhook_subscriptions"

const webhookSubscriptionColumns = `project_id, id, url, event_types, secret_enc, created_at_ms, secret_set_at_ms`

func scanWebhookSubscription(row pgx.Row) (*service.WebhookSubscriptionRecord, error) {
	var rec service.WebhookSubscriptionRecord
	if err := row.Scan(&rec.ProjectID, &rec.ID, &rec.URL, &rec.EventTypes, &rec.SecretEnc, &rec.CreatedAtMs, &rec.SecretSetAtMs); err != nil {
		return nil, err
	}
	if rec.EventTypes == nil {
		rec.EventTypes = []string{}
	}
	return &rec, nil
}

func insertWebhookSubscription(ctx context.Context, tx pgx.Tx, op string, rec *service.WebhookSubscriptionRecord) error {
	types := rec.EventTypes
	if types == nil {
		types = []string{}
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO project_webhook_subscriptions (`+webhookSubscriptionColumns+`)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		rec.ProjectID, rec.ID, rec.URL, types, rec.SecretEnc, rec.CreatedAtMs, rec.SecretSetAtMs)
	if isPgError(err, pgErrCodeForeignKeyViolation) {
		return fmt.Errorf("postgres: %s: %w: project %q", op, service.ErrNotFound, rec.ProjectID)
	}
	return wrapPgErr(op, err)
}

// CreateWebhookSubscription implements service.WebhookSubscriptionStore.
func (s *ProjectStore) CreateWebhookSubscription(ctx context.Context, rec *service.WebhookSubscriptionRecord, limit int) error {
	const op = "CreateWebhookSubscription"
	tx, err := s.pool.forProject(rec.ProjectID).Begin(ctx)
	if err != nil {
		return wrapPgErr(op, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockXact(ctx, tx, op, advisoryKey(webhookSubscriptionLockNamespace, rec.ProjectID)); err != nil {
		return err
	}
	var held int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM project_webhook_subscriptions WHERE project_id = $1`, rec.ProjectID).Scan(&held); err != nil {
		return wrapPgErr(op+"(count)", err)
	}
	if held >= limit {
		return service.ErrWebhookSubscriptionLimit
	}
	if err := insertWebhookSubscription(ctx, tx, op, rec); err != nil {
		return err
	}
	return wrapPgErr(op+"(commit)", tx.Commit(ctx))
}

// ListWebhookSubscriptions implements service.WebhookSubscriptionStore.
func (s *ProjectStore) ListWebhookSubscriptions(ctx context.Context, projectID string) ([]*service.WebhookSubscriptionRecord, error) {
	rows, err := s.pool.forProject(projectID).Query(ctx, `
		SELECT `+webhookSubscriptionColumns+` FROM project_webhook_subscriptions
		WHERE project_id = $1 ORDER BY id`, projectID)
	if err != nil {
		return nil, wrapPgErr("ListWebhookSubscriptions", err)
	}
	defer rows.Close()
	out := []*service.WebhookSubscriptionRecord{}
	for rows.Next() {
		rec, err := scanWebhookSubscription(rows)
		if err != nil {
			return nil, wrapPgErr("ListWebhookSubscriptions(scan)", err)
		}
		out = append(out, rec)
	}
	return out, wrapPgErr("ListWebhookSubscriptions(rows)", rows.Err())
}

// GetWebhookSubscription implements service.WebhookSubscriptionStore.
func (s *ProjectStore) GetWebhookSubscription(ctx context.Context, projectID, id string) (*service.WebhookSubscriptionRecord, error) {
	rec, err := scanWebhookSubscription(s.pool.forProject(projectID).QueryRow(ctx, `
		SELECT `+webhookSubscriptionColumns+` FROM project_webhook_subscriptions
		WHERE project_id = $1 AND id = $2`, projectID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, wrapPgErr("GetWebhookSubscription", err)
	}
	return rec, nil
}

// DeleteWebhookSubscription implements service.WebhookSubscriptionStore.
func (s *ProjectStore) DeleteWebhookSubscription(ctx context.Context, projectID, id string) (bool, error) {
	tag, err := s.pool.forProject(projectID).Exec(ctx, `DELETE FROM project_webhook_subscriptions WHERE project_id = $1 AND id = $2`, projectID, id)
	if err != nil {
		return false, wrapPgErr("DeleteWebhookSubscription", err)
	}
	return tag.RowsAffected() == 1, nil
}

// SetWebhookSubscriptionSecret implements service.WebhookSubscriptionStore.
func (s *ProjectStore) SetWebhookSubscriptionSecret(ctx context.Context, projectID, id, secretEnc string, setAtMs int64) (bool, error) {
	tag, err := s.pool.forProject(projectID).Exec(ctx, `
		UPDATE project_webhook_subscriptions SET secret_enc = $3, secret_set_at_ms = $4
		WHERE project_id = $1 AND id = $2`, projectID, id, secretEnc, setAtMs)
	if err != nil {
		return false, wrapPgErr("SetWebhookSubscriptionSecret", err)
	}
	return tag.RowsAffected() == 1, nil
}

// ImportWebhookSubscriptions implements service.WebhookSubscriptionStore.
func (s *ProjectStore) ImportWebhookSubscriptions(ctx context.Context, step string, recs []*service.WebhookSubscriptionRecord, doneAtMs int64) (bool, error) {
	const op = "ImportWebhookSubscriptions"
	return s.runUpgradeStep(ctx, op, step, doneAtMs, func(tx pgx.Tx) error {
		for _, rec := range recs {
			if err := setTxProject(ctx, tx, op, rec.ProjectID); err != nil {
				return err
			}
			if err := insertWebhookSubscription(ctx, tx, op, rec); err != nil {
				return err
			}
		}
		return nil
	})
}

// SCIMTokenDigest implements service.SCIMTokenStore.
func (s *ProjectStore) SCIMTokenDigest(ctx context.Context, projectID string) ([]byte, int64, error) {
	var (
		digest  []byte
		setAtMs int64
	)
	err := s.pool.forProject(projectID).QueryRow(ctx, `SELECT token_sha256, set_at_ms FROM project_scim_tokens WHERE project_id = $1`, projectID).Scan(&digest, &setAtMs)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, wrapPgErr("SCIMTokenDigest", err)
	}
	return digest, setAtMs, nil
}

// pgxExecer is what a pool and a transaction both write through.
type pgxExecer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

func upsertSCIMToken(ctx context.Context, q pgxExecer, op, projectID string, digest []byte, setAtMs int64) error {
	_, err := q.Exec(ctx, `
		INSERT INTO project_scim_tokens (project_id, token_sha256, set_at_ms) VALUES ($1, $2, $3)
		ON CONFLICT (project_id) DO UPDATE SET token_sha256 = EXCLUDED.token_sha256, set_at_ms = EXCLUDED.set_at_ms`,
		projectID, digest, setAtMs)
	if isPgError(err, pgErrCodeForeignKeyViolation) {
		return fmt.Errorf("postgres: %s: %w: project %q", op, service.ErrNotFound, projectID)
	}
	return wrapPgErr(op, err)
}

// SetSCIMToken implements service.SCIMTokenStore.
func (s *ProjectStore) SetSCIMToken(ctx context.Context, projectID string, digest []byte, setAtMs int64) error {
	return upsertSCIMToken(ctx, s.pool.forProject(projectID), "SetSCIMToken", projectID, digest, setAtMs)
}

// DeleteSCIMToken implements service.SCIMTokenStore.
func (s *ProjectStore) DeleteSCIMToken(ctx context.Context, projectID string) (bool, error) {
	tag, err := s.pool.forProject(projectID).Exec(ctx, `DELETE FROM project_scim_tokens WHERE project_id = $1`, projectID)
	if err != nil {
		return false, wrapPgErr("DeleteSCIMToken", err)
	}
	return tag.RowsAffected() == 1, nil
}

// ImportSCIMToken implements service.SCIMTokenStore.
func (s *ProjectStore) ImportSCIMToken(ctx context.Context, step, projectID string, digest []byte, doneAtMs int64) (bool, error) {
	const op = "ImportSCIMToken"
	return s.runUpgradeStep(ctx, op, step, doneAtMs, func(tx pgx.Tx) error {
		if digest == nil {
			return nil
		}
		if err := setTxProject(ctx, tx, op, projectID); err != nil {
			return err
		}
		return upsertSCIMToken(ctx, tx, op, projectID, digest, doneAtMs)
	})
}
