package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// MessageWords keeps the words projects wrote for their messages (message_words).
type MessageWords struct{ db *DB }

// NewMessageWords returns the store over db.
func NewMessageWords(db *DB) *MessageWords { return &MessageWords{db: db} }

// OfKind returns a project's own words for one kind, one row for each language it wrote them in.
func (s *MessageWords) OfKind(ctx context.Context, projectID, kind string) ([]identity.Words, error) {
	return all[identity.Words](ctx, s.db, `
		SELECT `+columns[identity.Words]()+`
		FROM message_words
		WHERE project_id = $1 AND kind = $2
		ORDER BY language`,
		projectID, kind)
}

// All returns every word a project wrote. It has no pages: there is at most one row for each kind and language.
func (s *MessageWords) All(ctx context.Context, projectID string) ([]identity.Words, error) {
	return all[identity.Words](ctx, s.db, `
		SELECT `+columns[identity.Words]()+`
		FROM message_words
		WHERE project_id = $1
		ORDER BY kind, language`,
		projectID)
}

// Languages returns the languages a project wrote any words in, sorted. A sign-in page asks for them before anybody
// is known, so it reads no words.
func (s *MessageWords) Languages(ctx context.Context, projectID string) ([]string, error) {
	return all[string](ctx, s.db, `
		SELECT DISTINCT language
		FROM message_words
		WHERE project_id = $1
		ORDER BY language`,
		projectID)
}

// Save writes words over the version w.Version, and returns the row as it is now, or nil where somebody saved first.
// Version 0 means that none were there. The statement holds the rule, so of two saves over one version one is written.
//
// A new row starts at the time of the save and not at 1. Words can be taken away and written again, and a version
// that came back would let somebody save over words they never read.
func (s *MessageWords) Save(ctx context.Context, w identity.Words) (*identity.Words, error) {
	if w.Version == 0 {
		w.Version = w.UpdatedAtMs
		sql, args := insertion("message_words", w)
		return one[identity.Words](ctx, s.db,
			sql+` ON CONFLICT (project_id, kind, language) DO NOTHING RETURNING `+columns[identity.Words](), args...)
	}
	return one[identity.Words](ctx, s.db, `
		UPDATE message_words
		SET subject = $5, body = $6, button = $7, version = GREATEST(version + 1, $9), updated_by = $8, updated_at_ms = $9
		WHERE project_id = $1 AND kind = $2 AND language = $3 AND version = $4
		RETURNING `+columns[identity.Words](),
		w.ProjectID, w.Kind, w.Language, w.Version, w.Subject, w.Body, w.Button, w.UpdatedBy, w.UpdatedAtMs)
}

// Delete takes a project's own words for a kind and language away, at the version read, and says whether it did. Of a
// save and a delete over one version one is done.
func (s *MessageWords) Delete(ctx context.Context, projectID, kind, language string, version int64) (bool, error) {
	tag, err := s.db.Exec(ctx, `
		DELETE FROM message_words
		WHERE project_id = $1 AND kind = $2 AND language = $3 AND version = $4`,
		projectID, kind, language, version)
	return tag.RowsAffected() == 1, err
}
