package nonhuman

import (
	"context"
	"fmt"
	"strings"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/audit"
)

// Sessions returns the sessions an identity has open, newest first. A line is written of every list but the owner's own.
func (s *Service) Sessions(ctx context.Context, surface Surface, id string) ([]store.NonHumanSession, error) {
	who, _, err := s.seen(ctx, surface, id)
	if err != nil {
		return nil, err
	}
	open, err := s.d.Sessions.Live(ctx, identity.ProjectOf(ctx).ID, store.NonHumanSessionsOf{IdentityIDs: []string{who.ID}}, s.now())
	if err != nil {
		return nil, fmt.Errorf("reading the sessions of a non-human identity: %w", err)
	}
	if authority(surface, identity.CallerOf(ctx), who) != identity.NonHumanIdentityAuthorityOwner {
		if err := s.keepLine(ctx, audit.EventNonHumanIdentitySessionsListed, who, nil); err != nil {
			return nil, err
		}
	}
	return open, nil
}

// RevokeSessions ends one session of an identity, or all of them where sid is empty, and says how many it ended. Its
// keys stay, so its program signs in again. A session that is not there, or is another identity's, is none and no
// error.
//
// It waits for a sign-in that runs at that moment, so none is missed.
func (s *Service) RevokeSessions(ctx context.Context, surface Surface, id, sid string) (int, error) {
	sid = strings.TrimSpace(sid)
	why := endByStaff
	if surface == SurfaceOwn {
		why = endElsewhere
	}
	gone := 0
	err := s.changing(ctx, surface, ActionRevokeSessions, id, nil, func(ctx context.Context, c change) error {
		var err error
		gone, err = s.ended(ctx, store.NonHumanSessionsOf{IdentityIDs: []string{c.who.ID}, SID: sid}, why, c.atMs)
		if err != nil {
			return err
		}
		details := map[string]any{"sessions_ended": gone}
		if sid != "" {
			details["session_id"] = sid
		}
		return s.keepLine(ctx, audit.EventNonHumanIdentitySessionsRevoked, c.who, details)
	})
	if err != nil {
		return 0, err
	}
	return gone, nil
}
