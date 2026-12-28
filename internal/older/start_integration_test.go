package older

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// moveStart does what a server does when it starts, in its order: the database is migrated, the settings are carried,
// the names are there, it listens, and it tells who lost a name. It says how many settings and people that were.
func moveStart(ctx context.Context, s *Service, migrate func() error, listen func()) (carried, told int, err error) {
	if err := migrate(); err != nil {
		return 0, 0, err
	}
	if carried, err = s.CarrySettings(ctx); err != nil {
		return 0, 0, err
	}
	if err := s.Ready(ctx); err != nil {
		return carried, 0, err
	}
	listen()
	told, err = s.TellLosers(ctx)
	return carried, told, err
}

func TestAStartAfterTheMove(t *testing.T) {
	t.Parallel()

	t.Run("two servers at once", func(t *testing.T) {
		t.Parallel()
		db, migrate := storetest.At(t, moveBefore)
		carryProject(t, db, "one", "active", `{"login": {"allowed_methods": "email_otp"}}`)
		lookAdd(
			t, db, "one", "users",
			lookRow{"id": "one-keeper", "email": "alice@acme.example", "email_verified": true, "email_verified_at_ms": 5},
			lookRow{"id": "one-loser", "email": "Alice+news@acme.example", "username": "alice-news"},
			lookRow{"id": "one-other", "email": "bob@acme.example", "email_verified": true, "email_verified_at_ms": 5},
		)
		carryProject(t, db, "two", "active", `{}`)
		lookAdd(
			t, db, "two", "users",
			lookRow{"id": "two-keeper", "phone_number": "+12025550101", "phone_verified": true, "phone_verified_at_ms": 9},
			lookRow{
				"id": "two-loser", "phone_number": "+12025550101", "phone_verified": true, "phone_verified_at_ms": 5,
				"email": "carol@beta.example", "email_verified": true, "email_verified_at_ms": 5,
			},
		)
		carryProject(t, db, "shut", "suspended", `{"login": {"require_2fa": true}}`)

		said := &tellSaid{lines: store.NewAuditEvents(db)}
		var (
			both          sync.WaitGroup
			start         = make(chan struct{})
			newest        = storetest.Newest(t)
			carried, told [2]int
			errs          [2]error
			listened      [2]bool
		)
		for i := range carried {
			s, _ := carryReal(db, said)
			both.Go(func() {
				<-start
				carried[i], told[i], errs[i] = moveStart(t.Context(), s, func() error { return migrate(newest) }, func() { listened[i] = true })
			})
		}
		close(start)
		both.Wait()
		require.NoError(t, errors.Join(errs[:]...))
		assert.ElementsMatch(t, []int{0, 3}, carried[:])
		assert.ElementsMatch(t, []int{0, 2}, told[:])
		assert.Equal(t, [2]bool{true, true}, listened)

		about := map[string]string{}
		for _, mail := range said.mails {
			assert.Equal(t, mailNameGone, mail.kind)
			about[mail.about.UserID] = mail.about.Fields["what"]
		}
		assert.Len(t, said.mails, 2)
		assert.Equal(t, map[string]string{"one-loser": identity.KindEmail, "two-loser": identity.KindPhone}, about)
		events := make([]string, 0, len(said.events))
		for _, event := range said.events {
			assert.Equal(t, eventAccount, event.Type)
			events = append(events, event.UserID)
		}
		assert.ElementsMatch(t, []string{"one-loser", "two-loser"}, events)
		for _, projectID := range []string{"one", "two"} {
			lost := 0
			for _, line := range tellLines(t, db, projectID) {
				if line.EventType == auditNameGone {
					lost++
					assert.Equal(t, projectID+"-loser", line.Target)
				}
			}
			assert.Equal(t, 1, lost, projectID)
		}
	})
	t.Run("a database whose names were not filled in", func(t *testing.T) {
		t.Parallel()
		db, to := storetest.At(t, moveEmpty)
		carryProject(t, db, "one", "active", `{}`)
		lookAdd(t, db, "one", "users", lookRow{"id": "alice", "email": "alice@acme.example", "email_verified": true})
		require.NoError(t, to(storetest.Newest(t)))
		_, err := db.Exec(lookCtx(t.Context(), "one"), `DELETE FROM identifiers WHERE project_id = $1`, "one")
		require.NoError(t, err)
		said := &tellSaid{lines: store.NewAuditEvents(db)}
		s, _ := carryReal(db, said)
		listened := false

		_, told, err := moveStart(t.Context(), s, func() error { return nil }, func() { listened = true })
		require.ErrorContains(t, err, copyMigration)
		require.ErrorContains(t, err, "project one")
		assert.False(t, listened)
		assert.Zero(t, told)
		assert.Empty(t, said.mails)
		assert.Empty(t, said.events)
	})
}
