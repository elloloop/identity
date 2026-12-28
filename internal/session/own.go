package session

import (
	"context"
	"fmt"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// Own says what is missing for the caller's own space. With recent, a way proved longer ago than the project's
// recent_seconds does not count.
//
// A session that got its account back and waits is not told apart here: the gate refuses it by itself, and says when
// the wait ends.
func (s *Service) Own(ctx context.Context, sid string, recent bool) (identity.Missing, error) {
	v, err := s.live(ctx, sid, "")
	if err != nil {
		return nil, err
	}
	if recent {
		return s.door.OwnSpaceRecent(v.Visitor), nil
	}
	return s.door.OwnSpace(v.Visitor), nil
}

// Strong says what is missing of a passkey, or of two steps, within the project's recent_seconds: of the ways the rule
// of tenantID counts, or of the person's own where tenantID is empty.
func (s *Service) Strong(ctx context.Context, sid, tenantID string) (identity.Missing, error) {
	v, err := s.live(ctx, sid, tenantID)
	if err != nil {
		return nil, err
	}
	if tenantID == "" {
		return s.door.OwnStrong(v.Visitor), nil
	}
	return s.door.CompanyStrong(v.Visitor), nil
}

// Held says whether a session got its account back and may change nothing yet.
func (s *Service) Held(ctx context.Context, sid string) (bool, error) {
	v, err := s.live(ctx, sid, "")
	if err != nil {
		return false, err
	}
	return door.InHold(v.Visitor), nil
}

// User returns the account of a session as that session may read it. Every answer that has the caller's account in it
// is read here or by door.Reads: a sign-in, a renewal, a QR sign-in, and what the caller reads of themselves.
func (s *Service) User(ctx context.Context, sid string) (*identity.User, error) {
	v, err := s.live(ctx, sid, "")
	if err != nil {
		return nil, err
	}
	u, err := s.d.People.User(ctx, v.Account.ID)
	if err != nil {
		return nil, fmt.Errorf("reading the account of a session: %w", err)
	}
	if u == nil {
		return nil, identity.Refuse(connect.CodeNotFound, refusal.RefreshUserNotFound, "the account is not there any more")
	}
	read := door.Reads(v.Visitor, *u)
	return &read, nil
}
