package service

import (
	"context"
	"errors"
	"fmt"

	"github.com/elloloop/identity/pkg/audit"
)

// A non-human identity manages its own sessions with the calls a human
// does: ListMySessions, RevokeSession, RevokeAllSessions and Logout. Its
// sessions are not refresh tokens (it holds none), so each of those calls
// asks first whether its caller is one, and serves it from the identity's
// own sessions.

// selfNonHumanIdentity returns the caller's account when it is a non-human
// identity, nil for any other caller.
// A service built without a repository keeps no non-human identity, so it
// finds none.
func selfNonHumanIdentity(ctx context.Context, repo Repository, userID string) (*User, error) {
	if userID == "" || repo == nil {
		return nil, nil
	}
	u, err := repo.GetUser(ctx, userID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, fmt.Errorf("fetch caller: %w", err)
	}
	if !u.IsNonHumanIdentity() {
		return nil, nil
	}
	return u, nil
}

// listOwnNonHumanIdentitySessions is ListMySessions for identity: its live
// sessions, the one signIn names marked current.
func (s *ProfileService) listOwnNonHumanIdentitySessions(ctx context.Context, identity *User, currentSID string) ([]*Session, error) {
	sessions, err := s.repo(ctx).ListNonHumanIdentitySessions(ctx, identity.ID)
	if err != nil {
		return nil, fmt.Errorf("list sessions: %w", err)
	}
	out := make([]*Session, 0, len(sessions))
	for _, session := range sessions {
		ends := session.IdleExpiresAtMs
		if ends == 0 {
			ends = session.ExpiresAtMs
		}
		out = append(out, &Session{
			ID: session.SID, IPAddress: session.IPAddress, UserAgent: session.UserAgent,
			CreatedAt: session.CreatedAtMs, LastUsedAt: session.RenewedAtMs, ExpiresAt: ends,
			Current: session.SID == currentSID,
		})
	}
	return out, nil
}

// revokeOwnNonHumanIdentitySessions ends one of identity's sessions, or all
// of them when sid is empty, and records it with the identity as actor.
func (s *ProfileService) revokeOwnNonHumanIdentitySessions(ctx context.Context, identity *User, sid string) (int, error) {
	ended, err := s.repo(ctx).RevokeNonHumanIdentitySessions(ctx, identity.ID, sid)
	if err != nil {
		return 0, fmt.Errorf("revoke sessions: %w", err)
	}
	if s.audit != nil {
		s.audit.Log(ctx, audit.EventNonHumanIdentitySessionsRevoked,
			audit.WithActor(identity.ID), audit.WithTarget(identity.ID), audit.WithSuccess(true),
			audit.WithDetails(map[string]any{"session_ids": ended}))
	}
	return len(ended), nil
}

// LogoutNonHumanIdentity ends the session a non-human identity's access
// token belongs to: it has no refresh token to present, so Logout ends the
// session its token names. Any other caller, or a token without a session,
// changes nothing, as Logout without a refresh token does.
func (s *ProfileService) LogoutNonHumanIdentity(ctx context.Context, userID, sid string) error {
	if sid == "" {
		return nil
	}
	identity, err := selfNonHumanIdentity(ctx, s.repo(ctx), userID)
	if err != nil || identity == nil {
		return err
	}
	_, err = s.revokeOwnNonHumanIdentitySessions(ctx, identity, sid)
	return err
}
