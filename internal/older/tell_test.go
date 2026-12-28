package older

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// tellMail is one message as it was asked for.
type tellMail struct {
	kind  string
	about identity.Told
}

// tellSaid keeps what was written and said of accounts that lost a name. Lines of the audit list go to their table, so
// that a test sees whether they were undone.
type tellSaid struct {
	identity.Events
	identity.Teller
	lines *store.AuditEvents

	mu     sync.Mutex
	events []identity.Event
	mails  []tellMail
	// fault returns the error of one step for one account: write, audit or tell.
	fault func(step, userID string) error
}

func (s *tellSaid) fails(step, userID string) error {
	if s.fault == nil {
		return nil
	}
	return s.fault(step, userID)
}

func (s *tellSaid) Write(_ context.Context, events ...identity.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, events...)
	return s.fails("write", events[0].UserID)
}

func (s *tellSaid) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	for i := range lines {
		lines[i].ID, lines[i].ProjectID, lines[i].OccurredAtMs = identity.NewID(), identity.ProjectOf(ctx).ID, 1
	}
	return errors.Join(s.fails("audit", lines[0].Target), s.lines.Insert(ctx, lines))
}

func (s *tellSaid) Tell(_ context.Context, kind string, about identity.Told) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mails = append(s.mails, tellMail{kind, about})
	return s.fails("tell", about.UserID)
}

// tellNew returns the service with what it writes and says.
func tellNew(db *store.DB) (*Service, *tellSaid) {
	said := &tellSaid{lines: store.NewAuditEvents(db)}
	return lookService(db, func(d *Deps) { d.Events, d.Teller = said, said }), said
}

// tellTwo adds a project in which the account loser lost a name that the account keeper has. The project is the first
// part of every id.
func tellTwo(t *testing.T, db *store.DB, projectID string, name lookRow) {
	t.Helper()
	carryProject(t, db, projectID, "active", `{}`)
	tellName(t, db, projectID, name)
}

func tellName(t *testing.T, db *store.DB, projectID string, name lookRow) {
	t.Helper()
	lookAdd(t, db, projectID, "users", lookRow{"id": projectID + "-loser"}, lookRow{"id": projectID + "-keeper"})
	lost := lookRow{"id": projectID + "-lost", "user_id": projectID + "-loser", "state": "taken_back", "taken_back_at_ms": 10}
	kept := lookRow{"id": projectID + "-kept", "user_id": projectID + "-keeper", "state": "active"}
	maps.Copy(lost, name)
	kept["kind"], kept["value"] = name["kind"], name["value"]
	lookAdd(t, db, projectID, "identifiers", lost, kept)
}

// tellAddress is an address an account wrote with a tag that signing in leaves out.
var tellAddress = lookRow{"kind": "email", "value": "alice@acme.example", "address": "alice+news@acme.example", "domain": "acme.example"}

// tellLines returns the audit lines of a project.
func tellLines(t *testing.T, db *store.DB, projectID string) []identity.AuditEvent {
	t.Helper()
	lines, err := store.NewAuditEvents(db).Page(lookCtx(t.Context(), projectID), store.ProjectAuditFilter{Limit: 10})
	require.NoError(t, err)
	return lines
}

func TestTellLosers(t *testing.T) {
	t.Parallel()
	ids := func(said *tellSaid) (events, mails []string) {
		for _, event := range said.events {
			events = append(events, event.UserID)
		}
		for _, mail := range said.mails {
			mails = append(mails, mail.about.UserID)
		}
		return events, mails
	}

	t.Run("two in two projects, once", func(t *testing.T) {
		t.Parallel()
		db, _ := storetest.At(t, moveEmpty)
		tellTwo(t, db, "one", tellAddress)
		tellTwo(t, db, "two", tellAddress)
		s, said := tellNew(db)

		told, err := s.TellLosers(t.Context())
		require.NoError(t, err)
		assert.Equal(t, 2, told)
		told, err = s.TellLosers(t.Context())
		require.NoError(t, err)
		assert.Zero(t, told)

		events, mails := ids(said)
		assert.Equal(t, []string{"one-loser", "two-loser"}, events)
		assert.Equal(t, []string{"one-loser", "two-loser"}, mails)
		assert.Len(t, tellLines(t, db, "one"), 1)
		assert.Len(t, tellLines(t, db, "two"), 1)
	})
	t.Run("nobody, and none who comes later", func(t *testing.T) {
		t.Parallel()
		db, _ := storetest.At(t, moveEmpty)
		carryProject(t, db, "one", "active", `{}`)
		s, said := tellNew(db)
		told, err := s.TellLosers(t.Context())
		require.NoError(t, err)
		assert.Zero(t, told)

		tellName(t, db, "one", tellAddress)
		told, err = s.TellLosers(t.Context())
		require.NoError(t, err)
		assert.Zero(t, told)
		assert.Empty(t, said.events)
		assert.Empty(t, said.mails)
	})
	t.Run("two servers at once", func(t *testing.T) {
		t.Parallel()
		db, _ := storetest.At(t, moveEmpty)
		tellTwo(t, db, "one", tellAddress)
		tellTwo(t, db, "two", tellAddress)
		s, said := tellNew(db)
		var (
			both  sync.WaitGroup
			start = make(chan struct{})
			told  [2]int
			errs  [2]error
		)
		for i := range told {
			both.Go(func() {
				<-start
				told[i], errs[i] = s.TellLosers(t.Context())
			})
		}
		close(start)
		both.Wait()
		require.NoError(t, errors.Join(errs[:]...))
		assert.ElementsMatch(t, []int{0, 2}, told[:])
		_, mails := ids(said)
		assert.Equal(t, []string{"one-loser", "two-loser"}, mails)
	})
	t.Run("a fault at the second leaves the first untold", func(t *testing.T) {
		t.Parallel()
		db, _ := storetest.At(t, moveEmpty)
		tellTwo(t, db, "one", tellAddress)
		tellTwo(t, db, "two", tellAddress)
		s, said := tellNew(db)
		fault := errors.New("a fault")
		said.fault = func(step, userID string) error {
			if step == "tell" && userID == "two-loser" {
				return fault
			}
			return nil
		}
		told, err := s.TellLosers(t.Context())
		require.ErrorIs(t, err, fault)
		assert.Zero(t, told)
		assert.Empty(t, tellLines(t, db, "one"))
		assert.Empty(t, tellLines(t, db, "two"))

		said.fault = nil
		told, err = s.TellLosers(t.Context())
		require.NoError(t, err)
		assert.Equal(t, 2, told, "the next start tells both")
		assert.Len(t, tellLines(t, db, "one"), 1)
		assert.Len(t, tellLines(t, db, "two"), 1)
	})
	t.Run("nobody is told after a fault", func(t *testing.T) {
		t.Parallel()
		db, _ := storetest.At(t, moveEmpty)
		tellTwo(t, db, "one", tellAddress)
		tellTwo(t, db, "two", tellAddress)
		s, said := tellNew(db)
		fault := errors.New("a fault")
		said.fault = func(string, string) error { return fault }
		_, err := s.TellLosers(t.Context())
		require.ErrorIs(t, err, fault)
		events, mails := ids(said)
		assert.Equal(t, []string{"one-loser"}, events)
		assert.Empty(t, mails)
	})
	t.Run("the names cannot be read", func(t *testing.T) {
		t.Parallel()
		db, _ := storetest.At(t, moveEmpty)
		tellTwo(t, db, "one", tellAddress)
		_, err := db.Exec(lookCtx(t.Context(), "one"), `ALTER TABLE identifiers RENAME TO identifiers_gone`)
		require.NoError(t, err)
		s, said := tellNew(db)
		_, err = s.TellLosers(t.Context())
		require.Error(t, err)
		assert.Empty(t, said.events)
	})
}

func TestTell(t *testing.T) {
	t.Parallel()
	db, _ := storetest.At(t, moveEmpty)
	for _, tc := range []struct {
		name, project string
		row           lookRow
		// left is another name of the account that lost one.
		left  lookRow
		which string
	}{
		{name: "an address, and nothing is left", project: "address", row: tellAddress, which: "alice+news@acme.example"},
		{
			name: "an address, and another one is left", project: "left", row: tellAddress, which: "alice+news@acme.example",
			left: lookRow{"kind": "email", "value": "alice@beta.example", "address": "alice@beta.example", "domain": "beta.example", "state": "active"},
		},
		{name: "a number", project: "number", row: lookRow{"kind": "phone", "value": "+12025550101"}, which: "+12025550101"},
		{name: "a username", project: "username", row: lookRow{"kind": "username", "value": "alice"}, which: "alice"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tellTwo(t, db, tc.project, tc.row)
			loser, lost := tc.project+"-loser", tc.project+"-lost"
			if tc.left != nil {
				left := maps.Clone(tc.left)
				left["user_id"] = loser
				lookAdd(t, db, tc.project, "identifiers", left)
			}
			s, said := tellNew(db)

			told, err := s.tellLosersOf(lookCtx(t.Context(), tc.project), tc.project)
			require.NoError(t, err)
			assert.Equal(t, 1, told)

			require.Len(t, said.events, 1)
			event := said.events[0]
			assert.NotEmpty(t, event.ID)
			assert.Equal(t, identity.Event{ID: event.ID, Type: "user.updated", UserID: loser}, event)

			lines := tellLines(t, db, tc.project)
			require.Len(t, lines, 1)
			assert.Equal(t, "identity_unlinked", lines[0].EventType)
			assert.Equal(t, loser, lines[0].Target)
			assert.True(t, lines[0].Success)
			kind, _ := tc.row["kind"].(string)
			assert.JSONEq(t, `{"identifier_id":"`+lost+`","kind":"`+kind+`","reason":"of_two"}`, string(lines[0].Details))

			// Typed is empty: a message to the address they lost would go to the account that has it.
			assert.Equal(t, []tellMail{{"way_removed", identity.Told{
				ProjectID: tc.project, EventID: event.ID, UserID: loser, Fields: map[string]string{"what": kind, "which": tc.which},
			}}}, said.mails)

			kept, err := json.Marshal([]any{event, lines})
			require.NoError(t, err)
			assert.NotContains(t, string(kept), tc.which, "neither says the name")
			everything, err := json.Marshal([]any{event, lines, said.mails[0].about})
			require.NoError(t, err)
			assert.NotContains(t, string(everything), "-keeper")
			assert.NotContains(t, string(everything), "-kept")
		})
	}
	for _, step := range []string{"write", "audit", "tell"} {
		t.Run("a fault at "+step, func(t *testing.T) {
			t.Parallel()
			project := "fault-at-" + step
			tellTwo(t, db, project, tellAddress)
			s, said := tellNew(db)
			fault := errors.New("a fault")
			said.fault = func(at, _ string) error {
				if at == step {
					return fault
				}
				return nil
			}
			told, err := s.tellLosersOf(lookCtx(t.Context(), project), project)
			require.ErrorIs(t, err, fault)
			assert.ErrorContains(t, err, project+"-loser")
			assert.NotContains(t, err.Error(), "@")
			assert.Zero(t, told)
		})
	}
}
