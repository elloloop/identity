package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/elloloop/identity/internal/identity"
)

// Apps reads and writes what makes a client an app that people open: whose it is, its kind, where it starts, where it
// is told, what it asks on top of the door, and what was seen of it.
//
// Table: apps
type Apps struct{ db *DB }

// NewApps returns the store.
func NewApps(db *DB) *Apps { return &Apps{db: db} }

// The times an app keeps of how it learns that a session ended.
const (
	SeenAsking   = "asked"
	SeenRenewing = "renewed"
	SeenTold     = "told"
)

// seenEveryMs is how long one of those times stands before it is written again.
const seenEveryMs = 60_000

// The indexes that let one SAML app have an entity id: one of the project's own, and one of each company.
const (
	oneOwnAppOfAnEntity    = "apps_saml_entity"
	oneTenantAppOfAnEntity = "apps_saml_tenant_entity"
)

// Get returns an app, or nil for a client with no app beside it.
func (a *Apps) Get(ctx context.Context, clientID string) (*identity.App, error) {
	return one[identity.App](ctx, a.db, `
		SELECT `+columns[identity.App]()+` FROM apps WHERE project_id = $1 AND client_id = $2`,
		identity.ProjectOf(ctx).ID, clientID)
}

// Some returns the apps of these clients, in the order of their ids. A client with no app is left out.
func (a *Apps) Some(ctx context.Context, clientIDs []string) ([]identity.App, error) {
	if len(clientIDs) == 0 {
		return nil, nil
	}
	return all[identity.App](ctx, a.db, `
		SELECT `+columns[identity.App]()+` FROM apps WHERE project_id = $1 AND client_id = ANY($2) ORDER BY client_id`,
		identity.ProjectOf(ctx).ID, clientIDs)
}

// OfTenant returns the apps of one company, in the order of their ids. By apps_by_tenant.
func (a *Apps) OfTenant(ctx context.Context, tenantID string) ([]identity.App, error) {
	if tenantID == "" {
		return nil, errors.New("store: the project's own apps are no company's")
	}
	return all[identity.App](ctx, a.db, `
		SELECT `+columns[identity.App]()+` FROM apps WHERE project_id = $1 AND tenant_id = $2 ORDER BY client_id`,
		identity.ProjectOf(ctx).ID, tenantID)
}

// Listed returns the project's own apps and those of the companies named that are on, have a place to start and have at
// least one line of access. The project's own come first, and then each company's together.
func (a *Apps) Listed(ctx context.Context, tenantIDs []string) ([]identity.App, error) {
	return all[identity.App](ctx, a.db, `
		SELECT `+columns[identity.App]("a")+` FROM apps a
		JOIN oidc_clients c ON c.project_id = a.project_id AND c.id = a.client_id
		WHERE a.project_id = $1 AND (a.tenant_id = '' OR a.tenant_id = ANY($2)) AND a.launch_url <> '' AND NOT c.disabled
			AND EXISTS (SELECT 1 FROM app_access l WHERE l.project_id = a.project_id AND l.client_id = a.client_id)
		ORDER BY a.tenant_id, a.client_id`, identity.ProjectOf(ctx).ID, tenantIDs)
}

// BySAMLEntity returns the project's own app that calls itself by an entity id, or nil. A company's app is never found
// by what it calls itself, as another company's may have the same name. By apps_saml_entity.
func (a *Apps) BySAMLEntity(ctx context.Context, entityID string) (*identity.App, error) {
	return one[identity.App](ctx, a.db, `
		SELECT `+columns[identity.App]()+` FROM apps
		WHERE project_id = $1 AND tenant_id = '' AND kind = 'saml' AND saml ->> 'entity_id' = $2`,
		identity.ProjectOf(ctx).ID, entityID)
}

// Put writes an app as its owner set it, and says false where another app of that owner has its SAML entity id. Then
// the transaction keeps nothing of what it did, so whoever is told false ends it. Whose app it is never changes, and
// what was seen of it stays.
func (a *Apps) Put(ctx context.Context, app identity.App) (bool, error) {
	if len(app.SAML) == 0 {
		app.SAML = json.RawMessage(`{}`) // It would be written as NULL, which the column does not take.
	}
	if len(app.ActsAt) == 0 {
		app.ActsAt = json.RawMessage(`[]`)
	}
	app.LastAskedAtMs, app.LastRenewedAtMs, app.LastToldAtMs, app.TellingFailsSinceMs = 0, 0, 0, 0
	sql, args := insertion("apps", app)
	tag, err := a.db.Exec(ctx, sql+`
		ON CONFLICT (project_id, client_id) DO UPDATE SET kind = EXCLUDED.kind, launch_url = EXCLUDED.launch_url,
			logo_url = EXCLUDED.logo_url, sign_out_url = EXCLUDED.sign_out_url, two_steps = EXCLUDED.two_steps,
			fresh_seconds = EXCLUDED.fresh_seconds, session_seconds = EXCLUDED.session_seconds, saml = EXCLUDED.saml,
			acts_at = EXCLUDED.acts_at,
			updated_by = EXCLUDED.updated_by, updated_at_ms = EXCLUDED.updated_at_ms
		WHERE apps.tenant_id = EXCLUDED.tenant_id`, args...)
	switch {
	case violates(err, oneOwnAppOfAnEntity), violates(err, oneTenantAppOfAnEntity):
		return false, nil
	case err != nil:
		return false, err
	case tag.RowsAffected() == 0:
		// Whoever writes an app has read under a lock whose it is, so this is a mistake and nobody's answer.
		return false, errors.New("store: an app was to be written for another owner than its own")
	}
	return true, nil
}

// Saw keeps that an app asked, renewed or took the word now: what is one of the Seen words. It writes at most once a
// minute for each, so an app that asks all day does not write all day. That it took the word also ends the time since
// when it takes none. An app that is gone is no error, as its last sessions are still told.
func (a *Apps) Saw(ctx context.Context, clientID, what string, atMs int64) error {
	var set string
	switch what {
	case SeenAsking:
		set = `SET last_asked_at_ms = $3 WHERE last_asked_at_ms < $4`
	case SeenRenewing:
		set = `SET last_renewed_at_ms = $3 WHERE last_renewed_at_ms < $4`
	case SeenTold:
		set = `SET last_told_at_ms = greatest(last_told_at_ms, $3), telling_fails_since_ms = 0
			WHERE (last_told_at_ms < $4 OR telling_fails_since_ms > 0)`
	default:
		return fmt.Errorf("store: an app cannot be seen to have %q", what)
	}
	_, err := a.db.Exec(ctx, `UPDATE apps `+set+` AND project_id = $1 AND client_id = $2`,
		identity.ProjectOf(ctx).ID, clientID, atMs, atMs-seenEveryMs)
	return err
}

// TellingFailed keeps since when an app takes no word, if it is not kept already.
func (a *Apps) TellingFailed(ctx context.Context, clientID string, atMs int64) error {
	_, err := a.db.Exec(ctx, `
		UPDATE apps SET telling_fails_since_ms = $3 WHERE project_id = $1 AND client_id = $2 AND telling_fails_since_ms = 0`,
		identity.ProjectOf(ctx).ID, clientID, atMs)
	return err
}

// Blind counts the apps that took no word, asked nothing and renewed nothing since a time, though somebody was inside
// then and somebody is inside now. An app session is over within hours, so the two are seldom one session. An app that
// was opened for the first time since then is not counted: it had nothing to learn yet.
func (a *Apps) Blind(ctx context.Context, sinceMs int64) (int, error) {
	var blind int
	err := a.db.QueryRow(ctx, `
		SELECT count(*) FROM apps a
		WHERE a.project_id = $1 AND greatest(a.last_asked_at_ms, a.last_renewed_at_ms, a.last_told_at_ms) < $2
			AND EXISTS (
				SELECT 1 FROM app_sessions s
				WHERE s.project_id = a.project_id AND s.client_id = a.client_id AND s.ended_at_ms = 0)
			AND EXISTS (
				SELECT 1 FROM app_sessions s
				WHERE s.project_id = a.project_id AND s.client_id = a.client_id AND s.began_at_ms < $2
					AND (s.ended_at_ms = 0 OR s.ended_at_ms >= $2))`,
		identity.ProjectOf(ctx).ID, sinceMs).Scan(&blind)
	return blind, err
}
