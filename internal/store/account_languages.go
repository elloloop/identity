package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// AccountLanguages keeps the language each account's messages go out in (account_languages).
type AccountLanguages struct{ db *DB }

// NewAccountLanguages returns the store over db.
func NewAccountLanguages(db *DB) *AccountLanguages { return &AccountLanguages{db: db} }

// Of returns what is kept for an account, or nil. By the primary key.
func (s *AccountLanguages) Of(ctx context.Context, projectID, userID string) (*identity.AccountLanguage, error) {
	return one[identity.AccountLanguage](ctx, s.db, `
		SELECT `+columns[identity.AccountLanguage]()+` FROM account_languages
		WHERE project_id = $1 AND user_id = $2`, projectID, userID)
}

// Heard keeps the language of an app where the person has chosen none. The statement leaves a chosen row alone, so a
// choice made at the same moment is never lost to an app. A sign-in in the language that is there writes nothing.
//
// By the primary key.
func (s *AccountLanguages) Heard(ctx context.Context, projectID, userID, language string, nowMs int64) error {
	sql, args := insertion("account_languages", identity.AccountLanguage{
		ProjectID: projectID, UserID: userID, Language: language, UpdatedAtMs: nowMs,
	})
	_, err := s.db.Exec(ctx, sql+`
		ON CONFLICT (project_id, user_id) DO UPDATE
		SET language = EXCLUDED.language, updated_at_ms = EXCLUDED.updated_at_ms
		WHERE NOT account_languages.chosen AND account_languages.language <> EXCLUDED.language`, args...)
	return err
}

// Choose keeps the language a person chose, whatever was there. By the primary key.
func (s *AccountLanguages) Choose(ctx context.Context, projectID, userID, language string, nowMs int64) error {
	sql, args := insertion("account_languages", identity.AccountLanguage{
		ProjectID: projectID, UserID: userID, Language: language, Chosen: true, UpdatedAtMs: nowMs,
	})
	_, err := s.db.Exec(ctx, sql+`
		ON CONFLICT (project_id, user_id) DO UPDATE
		SET language = EXCLUDED.language, chosen = true, updated_at_ms = EXCLUDED.updated_at_ms`, args...)
	return err
}

// Forget deletes what is kept for an account. Nothing there is no error. By the primary key.
func (s *AccountLanguages) Forget(ctx context.Context, projectID, userID string) error {
	_, err := s.db.Exec(ctx, `DELETE FROM account_languages WHERE project_id = $1 AND user_id = $2`, projectID, userID)
	return err
}
