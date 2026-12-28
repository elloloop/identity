package session

import (
	"context"
	"fmt"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// SignOut ends the session a refresh token is of. A token that is empty, unknown or of a session that is over already
// is no error, so an app can always sign out.
//
// The access token is not compared: a refresh token ends its own session, whoever is signed in on the same device. One
// that ran out or was used does so too, as whoever holds it may always sign out.
func (s *Service) SignOut(ctx context.Context, refreshToken string) error {
	if refreshToken == "" {
		caller := identity.CallerOf(ctx)
		if caller.Claims.Kind != identity.ClaimNonHuman || caller.SID == "" {
			return nil
		}
		// A non-human identity has no refresh token, so the session of its access token is the one it means.
		return s.Session(ctx, caller.SID, identity.End{Why: whySignedOut, By: caller.UserID})
	}
	row, err := s.d.Renewals.ByHash(ctx, digestOf(refreshToken))
	if err != nil {
		return fmt.Errorf("reading a refresh token: %w", err)
	}
	if row == nil {
		return nil
	}
	end := identity.End{Why: whySignedOut, By: row.UserID}
	if row.SID != "" {
		// Where its session was never written it is now, to end: else the token would be given one at its next renewal.
		if _, err := s.began(ctx, *row); err != nil {
			return err
		}
		return s.Session(ctx, row.SID, end)
	}
	// Nothing tells which session a token from before sessions were kept is of.
	_, err = s.Sessions(ctx, row.ProjectID, row.UserID, end)
	return err
}

// SignOutEverywhere ends every session of the caller, the one that asks included, and says how many. It asks for the
// account's password, or, where it has none, for one of the person's own ways proved a moment ago.
func (s *Service) SignOutEverywhere(ctx context.Context, password string) (int, error) {
	caller := identity.CallerOf(ctx)
	// A non-human identity has nothing to prove it with, and its end gives nobody anything.
	if caller.Claims.Kind != identity.ClaimNonHuman {
		if err := s.mayEndAll(ctx, password); err != nil {
			return 0, err
		}
	}
	return s.Sessions(ctx, identity.ProjectOf(ctx).ID, caller.UserID, identity.End{Why: whySignedOutEverywhere, By: caller.By()})
}

// mayEndAll checks that it is the person who ends all of their sessions, and not whoever found a device open. It is
// called outside every transaction, as checking a password is slow on purpose.
func (s *Service) mayEndAll(ctx context.Context, password string) error {
	caller := identity.CallerOf(ctx)
	has, err := s.d.People.CheckPassword(ctx, caller.UserID, password)
	if err != nil || has {
		return err
	}
	v, err := s.live(ctx, caller.SID, "")
	if err != nil {
		return err
	}
	missing := s.door.OwnSpaceRecent(v.Visitor)
	if door.OwnWays(v.Visitor) == 0 && v.Account.ManagedByTenantID != "" {
		// Whoever uses an account a company made has nothing of their own to prove it with, so the company's door is asked.
		if v, err = s.live(ctx, caller.SID, v.Account.ManagedByTenantID); err != nil {
			return err
		}
		missing = s.door.Company(v.Visitor)
	}
	if len(missing) > 0 {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.SessionEndsNeedProof, "prove one of your own ways again").Until(missing)
	}
	return nil
}

// Revoke ends one of the caller's own sessions, by its sid as the list of them shows it.
func (s *Service) Revoke(ctx context.Context, sid string) error {
	if sid == "" {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.SessionNotNamed, "name the session to end")
	}
	caller := identity.CallerOf(ctx)
	row, err := s.d.Sessions.Get(ctx, sid)
	if err != nil {
		return fmt.Errorf("reading a session: %w", err)
	}
	// The three are told in the same words, so nobody learns whether an id is somebody else's.
	if row == nil || row.UserID != caller.UserID || row.RevokedAtMs != 0 {
		return identity.Refuse(connect.CodeNotFound, refusal.SessionUnknown, "no such session")
	}
	why := whySignedOutElsewhere
	if sid == caller.SID {
		why = whySignedOut
	}
	return s.Session(ctx, sid, identity.End{Why: why, By: caller.By()})
}
