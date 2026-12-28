package store_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
)

func TestChange(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	said := func(code string) error { return fmt.Errorf("locking an account: %w", &pgconn.PgError{Code: code}) }
	meanwhile := func() error {
		return identity.Refuse(connect.CodeAborted, refusal.TenantConcurrentChange, "the company is changing: try again")
	}
	other := identity.Refuse(connect.CodeAborted, refusal.TenantChangedMeanwhile, "something else changed")
	fault := errors.New("it cannot be read")
	for name, tt := range map[string]struct {
		// each is what the tries come to, one after the other. What is not said comes to nothing.
		each  []error
		tries int
		want  error
	}{
		"nothing is in its way":                {tries: 1},
		"each waited for the other":            {each: []error{said("40P01")}, tries: 2},
		"it read what the other wrote":         {each: []error{said("40001")}, tries: 2},
		"what it had found is not so any more": {each: []error{meanwhile(), fmt.Errorf("leaving: %w", meanwhile())}, tries: 3},
		"that goes on":                         {each: []error{said("40P01"), meanwhile(), said("40001")}, tries: 3, want: meanwhile()},
		"a fault":                              {each: []error{fault}, tries: 1, want: fault},
		"a fault the second time":              {each: []error{meanwhile(), fault}, tries: 2, want: fault},
		"it is refused for something else":     {each: []error{other}, tries: 1, want: other},
		"a row that is there already":          {each: []error{said("23505")}, tries: 1, want: said("23505")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			id, tries := identity.NewID(), 0
			err := db.Change(ctx, meanwhile(), func(ctx context.Context) error {
				tries++
				if _, err := db.Exec(ctx,
					`INSERT INTO users (id, project_id, name, created_at_ms, updated_at_ms) VALUES ($1, $2, 'Alice', 1, 1)`,
					id, identity.ProjectOf(ctx).ID); err != nil {
					return err // The one before was not undone.
				}
				if tries <= len(tt.each) {
					return tt.each[tries-1]
				}
				return nil
			})
			assert.Equal(t, tt.tries, tries)
			if tt.want == nil {
				require.NoError(t, err)
			} else {
				require.EqualError(t, err, tt.want.Error())
			}
			var there bool
			require.NoError(t, db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE id = $1)`, id).Scan(&there))
			assert.Equal(t, tt.want == nil, there)
		})
	}
}
