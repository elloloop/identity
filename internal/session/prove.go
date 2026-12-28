package session

import (
	"context"
	"fmt"
	"slices"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// Add gives a session more proofs. Where tenantID is set and its door now opens, the token is for that company. Where it
// does not, the token is the one for no company: what was proved is kept, and what is still missing is in Places. A
// proof of a name that is no longer the account's is refused.
//
// It locks the account and then the session, so whatever else its caller locks of accounts comes before it: names an
// account gets with this proof are given first.
func (s *Service) Add(ctx context.Context, sid string, proved []identity.SessionProof, tenantID string) (identity.Token, error) {
	var token identity.Token
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		token = identity.Token{}
		if err := s.held(ctx, sid, proved); err != nil {
			return err
		}
		if err := s.d.Proofs.Insert(ctx, proofRows(identity.ProjectOf(ctx).ID, sid, proved, s.now())); err != nil {
			return fmt.Errorf("writing the proofs of a session: %w", err)
		}
		a, err := s.furtherIn(ctx, sid, proved, tenantID)
		if err != nil {
			return err
		}
		written, err := s.write(ctx, a)
		if err != nil {
			return err
		}
		if !written {
			return errVisitChanges
		}
		// Nothing is written after this, so the transaction waits for the signer once.
		signed, err := s.sign(ctx, a.claims, a.lifeSeconds)
		if err != nil {
			return err
		}
		token = a.token(signed)
		return nil
	})
	if err != nil {
		return identity.Token{}, err
	}
	return token, nil
}

// held keeps an account, the logins attached to it that were just proved, and then its session as they are until the
// transaction ends, in the order everybody takes them. It refuses a session that is over, and a proof of a name that is
// not the account's. Whether the account may still be used is for its caller to read, who says why not.
func (s *Service) held(ctx context.Context, sid string, proved []identity.SessionProof) error {
	row, err := s.d.Sessions.Get(ctx, sid)
	if err != nil {
		return fmt.Errorf("reading a session: %w", err)
	}
	if row == nil || row.RevokedAtMs != 0 {
		return s.over(ctx, row)
	}
	// This writes the account's row where the account has no name, so it comes before the row is shared below: two that
	// share it and then both write it would wait for each other.
	if err := s.d.People.Seen(ctx, row.UserID, false, s.now()); err != nil {
		return fmt.Errorf("writing when an account was last active: %w", err)
	}
	if _, err := s.d.Sessions.HoldAccount(ctx, row.UserID); err != nil {
		return fmt.Errorf("holding the account of a session: %w", err)
	}
	if len(proved) > 0 {
		v, err := s.d.Visitors.Of(ctx, row.UserID, "")
		if err != nil {
			return fmt.Errorf("reading the visitor: %w", err)
		}
		if v == nil {
			return errGone
		}
		if err := s.useAttached(ctx, *v, proved); err != nil {
			return err
		}
	}
	if row, err = s.d.Sessions.Hold(ctx, sid); err != nil {
		return fmt.Errorf("holding a session: %w", err)
	}
	if row == nil || row.RevokedAtMs != 0 {
		return s.over(ctx, row)
	}
	return nil
}

// furtherIn decides where a session comes in with the proofs it was just given: the company named, or no company.
func (s *Service) furtherIn(ctx context.Context, sid string, proved []identity.SessionProof, tenantID string) (admission, error) {
	set, err := s.settings(ctx)
	if err != nil {
		return admission{}, err
	}
	doors := []string{""}
	if tenantID != "" {
		doors = append(doors, tenantID)
	}
	all := make([]store.Visiting, 0, len(doors))
	for _, at := range doors {
		v, err := s.live(ctx, sid, at)
		if err != nil {
			return admission{}, err
		}
		all = append(all, *v)
	}
	// The account is held by now, so nobody merges it or switches it off after this.
	if err := mayBe(all[0].Account); err != nil {
		return admission{}, s.refused(ctx, all[0], err)
	}
	if err := s.notePhones(ctx, all[0], proved); err != nil {
		return admission{}, err
	}
	return firstDoor(all, set, tenantID)
}

// Again gives a session one more refresh token, for an answer that was lost on its way and asked for once more. The
// first token ends when this one is first used, and the other way round.
func (s *Service) Again(ctx context.Context, sid string) (identity.SignedIn, error) {
	var in identity.SignedIn
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		if err := s.held(ctx, sid, nil); err != nil {
			return err
		}
		v, err := s.live(ctx, sid, "")
		if err != nil {
			return err
		}
		if err := mayBe(v.Account); err != nil {
			return s.refused(ctx, *v, err)
		}
		in, err = s.signedIn(ctx, sid, "", false)
		return err
	})
	if err != nil {
		return identity.SignedIn{}, err
	}
	return in, nil
}

// Would says what a session with these proofs would open, without opening one. heldBy is the company whose ways are all
// the account has, or empty.
func (s *Service) Would(ctx context.Context, userID string, proved []identity.SessionProof, tenantID string) (own, company identity.Missing, heldBy string, err error) {
	v, err := s.wouldBe(ctx, userID, proved, "")
	if err != nil {
		return nil, nil, "", err
	}
	own, heldBy = s.door.OwnSpace(v.Visitor), door.HeldBy(v.Visitor)
	if tenantID == "" {
		return own, nil, heldBy, nil
	}
	at, err := s.wouldBe(ctx, userID, proved, tenantID)
	if err != nil {
		return nil, nil, "", err
	}
	if at.Membership.ID == "" || at.Tenant.Status != tenantClaimed {
		return own, door.Never(), heldBy, nil
	}
	return own, s.door.Company(at.Visitor), heldBy, nil
}

// wouldBe is an account at one door with proofs that no session has yet.
func (s *Service) wouldBe(ctx context.Context, userID string, proved []identity.SessionProof, tenantID string) (store.Visiting, error) {
	v, err := s.d.Visitors.Of(ctx, userID, tenantID)
	if err != nil {
		return store.Visiting{}, fmt.Errorf("reading the visitor: %w", err)
	}
	if v == nil {
		return store.Visiting{}, errGone
	}
	now := s.now()
	v.Proofs = proofRows(identity.ProjectOf(ctx).ID, "", proved, now)
	done, err := s.completed(ctx, []store.Visiting{*v}, now)
	if err != nil {
		return store.Visiting{}, err
	}
	return done[0], nil
}

// Enters says whether Open would let in a new account that does not stand yet. Its error is the refusal Open would give.
func (s *Service) Enters(ctx context.Context, u *identity.User) error {
	return s.gates(ctx, u, identity.NewSession{UserID: u.ID, NewAccount: true})
}

// Pretend returns what Open would for an account that does not exist, so a sign-up with a name somebody holds reads
// like any other. u is that account as the answer to its sign-up shows it. It is asked what a new one is, and refused in
// the same words. Its tokens look like all others and open nothing: no session has their sid, and no row their digest.
//
// Its caller evens out the time, as it does for the message it sends.
func (s *Service) Pretend(ctx context.Context, u *identity.User) (identity.SignedIn, error) {
	if err := s.Enters(ctx, u); err != nil {
		return identity.SignedIn{}, err
	}
	set, err := s.settings(ctx)
	if err != nil {
		return identity.SignedIn{}, err
	}
	now := s.now()
	done, err := s.completed(ctx, []store.Visiting{newcomer(identity.ProjectOf(ctx).ID, u.ID, now)}, now)
	if err != nil {
		return identity.SignedIn{}, err
	}
	v := done[0]
	refreshToken, _, err := s.renewal(ctx, set, v.Session.SID, u.ID, now)
	if err != nil {
		return identity.SignedIn{}, err
	}
	a, err := admit(v, set, false)
	if err != nil {
		return identity.SignedIn{}, err
	}
	signed, err := s.sign(ctx, a.claims, a.lifeSeconds)
	if err != nil {
		return identity.SignedIn{}, err
	}
	in := summary(done, set.ProvedAddress)
	in.NewAccount = true
	return withTokens(in, a.token(signed), refreshToken), nil
}

// newcomer is somebody who signed up with a password a moment ago, at their own space: the one kind of sign-up that
// answers before the address is proved, and so the one that has to read the same when somebody else holds the address.
func newcomer(projectID, userID string, nowMs int64) store.Visiting {
	sid := identity.NewID()
	return store.Visiting{
		Visitor: identity.Visitor{
			UserID:      userID,
			Credentials: []identity.Credential{{Kind: door.HeldPassword}},
			Proofs: proofRows(projectID, sid, []identity.SessionProof{
				{AttemptID: identity.NewID(), Way: identity.WayPassword},
			}, nowMs),
		},
		Account: store.VisitedAccount{ID: userID, Kind: identity.UserKindHuman, Status: identity.StatusActive},
		Session: store.SessionRow{ID: identity.NewID(), ProjectID: projectID, SID: sid, UserID: userID, CreatedAtMs: nowMs},
	}
}

// proofRows are proofs as a session keeps them. A proof that no attempt stands behind has the session's own id in its
// place, and one from a replica whose clock is ahead was made now. Of two with the same attempt and identifier the first
// stays, as two steps where either says so.
func proofRows(projectID, sid string, proved []identity.SessionProof, nowMs int64) []identity.SessionProof {
	rows := make([]identity.SessionProof, 0, len(proved))
	for _, p := range proved {
		p.ProjectID, p.SID = projectID, sid
		if p.AttemptID == "" {
			p.AttemptID = sid
		}
		if p.ProvedAtMs == 0 || p.ProvedAtMs > nowMs {
			p.ProvedAtMs = nowMs
		}
		same := slices.IndexFunc(rows, func(row identity.SessionProof) bool {
			return row.AttemptID == p.AttemptID && row.IdentifierID == p.IdentifierID
		})
		if same >= 0 {
			rows[same].TwoSteps = rows[same].TwoSteps || p.TwoSteps
			continue
		}
		rows = append(rows, p)
	}
	return rows
}
