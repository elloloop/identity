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
// IssuedFor is the digest of the token it was given out for, and empty for the first of its app session. Nil says that
// nobody knows, as a release that keeps no such record wrote it. RetiredAtMs is when it was taken back unused, as the
// answer that carried it was lost. Nil is never.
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
	IssuedFor         []byte `db:"issued_for"`
	RetiredAtMs       *int64 `db:"retired_at_ms"`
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

// AnswerLost says whether the answer to a renewal token that was traded never reached anybody: tokens were given out for
// it, and none of them was ever traded. It is RefreshTokens.AnswerLost for an app: false, too, where nothing is on
// record, where the app session has a token nobody knows the origin of that was made since this one was, and where its
// answer was lost identity.MostLostAnswers times before. The caller holds the app session. By app_renewals_by_session.
func (a *AppSessions) AnswerLost(ctx context.Context, row AppRenewal) (bool, error) {
	lost, err := one[bool](ctx, a.db, `
		SELECT COALESCE(bool_or(issued_for = $3 AND used_at_ms = 0), false)
			AND NOT COALESCE(bool_or(issued_for = $3 AND retired_at_ms IS NULL AND used_at_ms <> 0
				OR issued_for IS NULL AND sha256 <> $3 AND made_at_ms >= $4), false)
			AND count(DISTINCT retired_at_ms) FILTER (WHERE issued_for = $3) < $5
		FROM app_renewals WHERE project_id = $1 AND app_session_id = $2`,
		identity.ProjectOf(ctx).ID, row.AppSessionID, row.SHA256, row.MadeAtMs-clocksApartMs, identity.MostLostAnswers)
	if err != nil {
		return false, err
	}
	return *lost, nil
}

// RetireRenewals takes back the untraded tokens that were given out for another, stops the access tokens given out with
// them, and says how many. They count as traded from then on, and so long ago that no replay time reaches back to it,
// as in RefreshTokens.Retire. By app_renewals_by_session.
func (a *AppSessions) RetireRenewals(ctx context.Context, row AppRenewal, atMs int64) (Retired, error) {
	retired, err := one[Retired](ctx, a.db, `
		WITH taken AS (
			UPDATE app_renewals SET retired_at_ms = $4, used_at_ms = $5, access_sha256 = NULL, access_expires_at_ms = 0
			WHERE project_id = $1 AND app_session_id = $2 AND issued_for = $3 AND used_at_ms = 0
			RETURNING sha256
		)
		SELECT (SELECT count(*) FROM taken) AS retired_now,
			(SELECT count(*) FROM app_renewals
				WHERE project_id = $1 AND app_session_id = $2 AND issued_for = $3 AND retired_at_ms IS NOT NULL) AS retired_before`,
		identity.ProjectOf(ctx).ID, row.AppSessionID, row.SHA256, atMs, usedLongAgo(atMs))
	if err != nil {
		return Retired{}, err
	}
	return *retired, nil
}

// RenewalOfAccess returns the renewal token that an access token was given out with, or nil where the access token
// stopped or never was. Whether it has run out is the caller's to say.
func (a *AppSessions) RenewalOfAccess(ctx context.Context, accessDigest []byte) (*AppRenewal, error) {
	return one[AppRenewal](ctx, a.db, `SELECT `+columns[AppRenewal]()+` FROM app_renewals
		WHERE project_id = $1 AND access_sha256 = $2`, identity.ProjectOf(ctx).ID, accessDigest)
}
