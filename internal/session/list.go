package session

import (
	"cmp"
	"context"
	"fmt"
	"slices"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// Listed is one of a person's sessions, as their list shows it. Current is the one that asks.
type Listed struct {
	store.LiveSession
	Current bool
}

// List returns the live sessions of the caller, the last used first. A session's id is its sid, which stays over every
// renewal, so a page that waits still names the right one.
func (s *Service) List(ctx context.Context) ([]Listed, error) {
	caller := identity.CallerOf(ctx)
	read := s.ofHuman
	if caller.Claims.Kind == identity.ClaimNonHuman {
		read = s.ofIdentity
	}
	sessions, err := read(ctx, caller.UserID)
	if err != nil {
		return nil, fmt.Errorf("reading the sessions of an account: %w", err)
	}
	listed := make([]Listed, len(sessions))
	for i, one := range sessions {
		listed[i] = Listed{LiveSession: one, Current: one.SID == caller.SID}
	}
	return listed, nil
}

// ofHuman are the live sessions of a person, each with the device of its newest refresh token.
func (s *Service) ofHuman(ctx context.Context, userID string) ([]store.LiveSession, error) {
	return s.d.Renewals.LiveOf(ctx, userID, s.now())
}

// ofIdentity are the live sessions of a non-human identity, which have no refresh token.
func (s *Service) ofIdentity(ctx context.Context, userID string) ([]store.LiveSession, error) {
	rows, err := s.d.NonHumans.Live(ctx, identity.ProjectOf(ctx).ID, store.NonHumanSessionsOf{IdentityIDs: []string{userID}}, s.now())
	if err != nil {
		return nil, err
	}
	sessions := make([]store.LiveSession, len(rows))
	for i, row := range rows {
		sessions[i] = identityLine(row)
	}
	slices.SortFunc(sessions, func(a, b store.LiveSession) int {
		return cmp.Or(cmp.Compare(b.LastUsedAtMs, a.LastUsedAtMs), cmp.Compare(a.SID, b.SID))
	})
	return sessions, nil
}
