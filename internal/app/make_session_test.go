package app

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/session"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// peopleSessions reads sessions for the check of a token from the table that the area of sessions writes.
type peopleSessions struct {
	service.Repository
	rows *store.Sessions
}

func (s peopleSessions) GetSessionBySid(ctx context.Context, sid string) (*service.SessionRecord, error) {
	row, err := s.rows.Get(ctx, sid)
	if err != nil || row == nil {
		return nil, err
	}
	return &service.SessionRecord{SID: row.SID, UserID: row.UserID, RevokedAtMs: row.RevokedAtMs}, nil
}

func TestMakeSession(t *testing.T) {
	t.Parallel()

	t.Run("made", func(t *testing.T) {
		t.Parallel()
		peopleMade(t, "session", makeSession)
	})

	t.Run("a project that is suspended is asked for first, then a name, and a parent last", func(t *testing.T) {
		t.Parallel()
		h, _ := peopleHost(t, store.New(nil))
		a := peopleAreas(t, h)
		// One whom each of the three refuses.
		ctx := peopleIn(identity.WithProject(t.Context(), identity.Project{ID: "acme-project"}), identity.Project{},
			service.ProjectScope{Suspended: true})
		child := &identity.User{ID: "a-child", IsAnonymous: true, Status: identity.StatusPendingParentalConsent}

		gates := peopleNeeds[session.Deps](t, a.session.Service).Gates
		require.Len(t, gates, 3)
		for i, want := range []struct {
			code   connect.Code
			reason refusal.Reason
		}{
			{connect.CodeNotFound, refusal.ProjectUnknown},
			{connect.CodePermissionDenied, refusal.AnonymousDisabled},
			{connect.CodeFailedPrecondition, refusal.ParentalConsentRequired},
		} {
			peopleRefused(t, gates[i].Enter(ctx, child, identity.NewSession{}), want.code, want.reason)
		}
	})

	t.Run("a session that ends is forgotten by the check of tokens at once", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		h, clock := peopleHost(t, db, func(deps *Deps) {
			deps.Config.RevocationMode, deps.Config.SessionCacheTTLSeconds = config.RevocationModeSession, 60
			deps.Repo = peopleSessions{rows: store.NewSessions(db)}
		})
		a := peopleAreas(t, h)
		storetest.Accounts(ctx, t, db, 1)
		userID := storetest.AccountID(ctx, 1)
		for _, sid := range []string{"ends", "stays"} {
			require.NoError(t, store.NewSessions(db).Insert(ctx, store.SessionRow{
				ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, SID: sid, UserID: userID, CreatedAtMs: clock.Load(),
			}))
			state, err := h.cache.Lookup(ctx, sid)
			require.NoError(t, err)
			require.Equal(t, middleware.SessionStateActive, state)
		}

		require.NoError(t, a.session.Session(ctx, "ends", identity.End{Why: "signed_out", By: userID}))

		// The clock stands still, so what was remembered would still be believed.
		for sid, want := range map[string]middleware.SessionState{
			"ends": middleware.SessionStateRevoked, "stays": middleware.SessionStateActive,
		} {
			state, err := h.cache.Lookup(ctx, sid)
			require.NoError(t, err)
			assert.Equal(t, want, state, sid)
		}
	})

	t.Run("a host that remembers no session has none to forget", func(t *testing.T) {
		t.Parallel()
		h, _ := peopleHost(t, store.New(nil))
		require.Nil(t, h.cache)
		assert.NotPanics(t, func() { remembered{h.cache}.Invalidate("some-session") })
	})
}
