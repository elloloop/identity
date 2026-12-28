package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// AppRenewal is a token that an app renews an app session with, by its digest. An app session may have more than one
// that was not used yet, as two that renew at the same moment each go on with one of their own. The used ones stay
// while it lasts, so that a copy is known for one.
//
// AccessSHA256 is the digest of the access token given out with it, or nil where there is none any more.
//
// Table: app_renewals
type AppRenewal struct {
	SHA256            []byte `db:"sha256"`
	ProjectID         string `db:"project_id"`
	AppSessionID      string `db:"app_session_id"`
	MadeAtMs          int64  `db:"made_at_ms"`
	UsedAtMs          int64  `db:"used_at_ms"`
	AccessSHA256      []byte `db:"access_sha256"`
	AccessExpiresAtMs int64  `db:"access_expires_at_ms"`
}

// AddRenewal keeps the digest of a renewal token. Its app session is one that Renewed found live in the same
// transaction.
func (a *AppSessions) AddRenewal(ctx context.Context, row AppRenewal) error {
	return insert(ctx, a.db, "app_renewals", row)
}

// Renewal returns a renewal token of an app session by its digest, used or not, or nil.
func (a *AppSessions) Renewal(ctx context.Context, appSessionID string, digest []byte) (*AppRenewal, error) {
	return one[AppRenewal](ctx, a.db, `SELECT `+columns[AppRenewal]()+` FROM app_renewals
		WHERE project_id = $1 AND app_session_id = $2 AND sha256 = $3`, identity.ProjectOf(ctx).ID, appSessionID, digest)
}

// UseRenewal writes when a renewal token was traded first, and stops the access token given out with it. One that was
// traded before keeps its time.
func (a *AppSessions) UseRenewal(ctx context.Context, digest []byte, nowMs int64) error {
	_, err := a.db.Exec(ctx, `
		UPDATE app_renewals SET used_at_ms = $3, access_sha256 = NULL, access_expires_at_ms = 0
		WHERE project_id = $1 AND sha256 = $2 AND used_at_ms = 0`, identity.ProjectOf(ctx).ID, digest, nowMs)
	return err
}

// RenewalOfAccess returns the renewal token that an access token was given out with, or nil where the access token
// stopped or never was. Whether it has run out is the caller's to say.
func (a *AppSessions) RenewalOfAccess(ctx context.Context, accessDigest []byte) (*AppRenewal, error) {
	return one[AppRenewal](ctx, a.db, `SELECT `+columns[AppRenewal]()+` FROM app_renewals
		WHERE project_id = $1 AND access_sha256 = $2`, identity.ProjectOf(ctx).ID, accessDigest)
}
