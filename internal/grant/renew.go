package grant

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// errCopy ends the transaction of a renewal whose refresh token turned out to be a copy. Nothing of it stays, and the
// grant is ended in a transaction of its own after it.
var errCopy = errors.New("grant: the refresh token was used before")

// Renew gives a program new tokens for a refresh token.
//
// A refresh token is good once. Two processes of one program often hold the same file and renew at the same moment, so
// within Times.ReplaySeconds of its first use the same one is taken again, and each process goes on with a token of its
// own. Later, what it was traded for tells. Where none of that was ever used, the answer was lost: it is taken back, and
// the program is answered anew. Else there is a copy in somebody's hands: nobody can say whose, so the grant ends and the
// person is told. So it does where the answer was lost identity.MostLostAnswers times before. Where Times.ReplaySeconds
// is 0 no token is taken a second time, whatever became of its answer.
//
// The grant ends here for a copy and for nothing else. What a rule refuses today it may let in tomorrow, so a renewal that
// is refused leaves the refresh token good.
func (s *Service) Renew(ctx context.Context, c Credentials, refresh, scope string, resources []string) (Tokens, error) {
	project := identity.ProjectOf(ctx)
	if !project.Ways.Programs.On {
		return Tokens{}, programsOff()
	}
	p, err := s.calling(ctx, c)
	if err != nil {
		return Tokens{}, err
	}
	t, g, err := s.ofRefresh(ctx, *p, refresh, resources)
	if err != nil {
		return Tokens{}, err
	}
	good, err := s.judged(ctx, t, s.now())
	if err != nil {
		return Tokens{}, err
	}
	switch good {
	case tokenGood, tokenLost:
	case tokenCopy:
		return Tokens{}, s.endCopied(ctx, g, c.Network)
	default:
		return Tokens{}, renewalDead()
	}
	// Each renewal is signed and kept. A program that asks for one after the other would fill the table with them.
	if !s.d.Asked.Allow(limitKey(ctx, "renewal", g.ID), time.UnixMilli(s.now())) {
		return Tokens{}, identity.Refuse(connect.CodeResourceExhausted, refusal.ProgramsAskTooOften,
			"This program renews too often. Wait a minute, then try again.")
	}

	fewer := g
	if fewer.Scopes, err = narrowed(g.Scopes, scope); err != nil {
		return Tokens{}, err
	}
	j, err := s.kept(ctx, fewer, c.Network)
	if err != nil {
		return Tokens{}, err
	}
	if err := s.notLet(ctx, j); err != nil {
		return Tokens{}, err
	}
	f := factsOf(g, j)
	access, seconds, err := s.signed(ctx, f)
	if err != nil {
		return Tokens{}, err
	}
	next, kept := newSecret(identity.ProgramRefreshPrefix)
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error { return s.turnOver(ctx, g, t.SHA256, kept) })
	switch {
	case errors.Is(err, errCopy):
		return Tokens{}, s.endCopied(ctx, g, c.Network)
	case err != nil:
		return Tokens{}, err
	}
	s.seen(ctx, g.ClientID)
	return Tokens{Access: access, Seconds: seconds, Refresh: next, Scopes: f.Scopes}, nil
}

// ofRefresh reads a refresh token with its grant, if both are the program's own and the grant is live. What is wrong is
// one refusal, so that nobody learns whose token they have.
func (s *Service) ofRefresh(ctx context.Context, p known, refresh string, resources []string) (identity.ProgramToken, identity.ProgramGrant, error) {
	no := func(err error) (identity.ProgramToken, identity.ProgramGrant, error) {
		return identity.ProgramToken{}, identity.ProgramGrant{}, err
	}
	t, err := s.d.Tokens.Get(ctx, digest(refresh))
	if err != nil {
		return no(fmt.Errorf("reading a refresh token: %w", err))
	}
	if t == nil || t.Kind != identity.ProgramRefresh {
		return no(renewalDead())
	}
	g, err := s.d.Grants.Get(ctx, t.GrantID)
	if err != nil {
		return no(fmt.Errorf("reading the grant of a refresh token: %w", err))
	}
	if g == nil || g.EndedAtMs != 0 || g.ClientID != p.ClientID || !isOnly(resources, g.Resource) {
		return no(renewalDead())
	}
	return *t, *g, nil
}

// turnOver is the transaction of Renew: it notes that a refresh token is used, and keeps the next one. Both are digests.
//
// Whoever ends the grant locks it as this does. So one that ended meanwhile gives nothing, and one that ends a moment
// later takes the new token with it. The token is judged again, as another renewal may have been waited for.
func (s *Service) turnOver(ctx context.Context, g identity.ProgramGrant, used, next []byte) error {
	live, err := s.d.Grants.Lock(ctx, store.ProgramGrantsOf{ID: g.ID})
	if err != nil {
		return fmt.Errorf("holding the grant of a refresh token: %w", err)
	}
	if len(live) == 0 {
		return renewalDead()
	}
	t, err := s.d.Tokens.Get(ctx, used)
	if err != nil {
		return fmt.Errorf("reading a refresh token: %w", err)
	}
	if t == nil {
		return renewalDead()
	}
	now := s.now()
	good, err := s.judged(ctx, *t, now)
	if err != nil {
		return err
	}
	switch good {
	case tokenGood:
	case tokenLost:
		if err := s.takeBack(ctx, g, *t, now); err != nil {
			return err
		}
	case tokenCopy:
		return errCopy
	default:
		return renewalDead()
	}
	if _, err := s.d.Tokens.Use(ctx, used, now); err != nil {
		return fmt.Errorf("writing down that a refresh token was used: %w", err)
	}
	if err := s.d.Tokens.Insert(ctx, identity.ProgramToken{
		SHA256: next, ProjectID: g.ProjectID, GrantID: g.ID, Kind: identity.ProgramRefresh, MadeAtMs: now, ExpiresAtMs: g.EndsAtMs,
		IssuedFor: used,
	}); err != nil {
		return fmt.Errorf("keeping a refresh token: %w", err)
	}
	if err := s.d.Grants.Used(ctx, g.ID, now, seenEveryMs); err != nil {
		return fmt.Errorf("writing down that a grant is used: %w", err)
	}
	store.After(ctx, func(ctx context.Context) {
		observability.LoggerFor(ctx, s.d.Log).Info("program_renewed",
			refusal.ProjectID(g.ProjectID), refusal.TenantID(g.TenantID), refusal.UserID(g.UserID),
			zap.String("grant_id", g.ID), zap.String("client_id", g.ClientID))
	})
	return nil
}

// takeBack retires what was given out for a refresh token whose answer was lost, so that of all its answers only the one
// that is kept now can be used. The grant is held by now, so of two that come with the same token late, the second takes
// back what the first got.
func (s *Service) takeBack(ctx context.Context, g identity.ProgramGrant, t identity.ProgramToken, nowMs int64) error {
	retired, err := s.d.Tokens.Retire(ctx, t, nowMs)
	if err != nil {
		return fmt.Errorf("taking back what was given out for a refresh token: %w", err)
	}
	store.After(ctx, func(ctx context.Context) {
		observability.LoggerFor(ctx, s.d.Log).Info("program_lost_answer_accepted",
			refusal.ProjectID(g.ProjectID), refusal.TenantID(g.TenantID), refusal.UserID(g.UserID),
			zap.String("grant_id", g.ID), zap.String("client_id", g.ClientID),
			zap.Int64("seconds_since_use", (nowMs-t.UsedAtMs)/1000),
			zap.Int("retired", retired.Now), zap.Int("retired_before", retired.Before))
	})
	return nil
}

// tokenState says what a refresh token is still good for.
type tokenState int

// The states. A spent one was used longer ago than two processes of one program are apart. What was given out for it says
// whether its answer was lost or it is a copy, and judged reads that.
const (
	tokenDead tokenState = iota
	tokenGood
	tokenSpent
	tokenLost
	tokenCopy
)

// judged says what a refresh token is good for now, and never tokenSpent.
func (s *Service) judged(ctx context.Context, t identity.ProgramToken, nowMs int64) (tokenState, error) {
	good := stateOf(t, identity.ProjectOf(ctx).Ways.Times.ReplaySeconds, nowMs)
	if good != tokenSpent {
		return good, nil
	}
	lost, err := s.d.Tokens.AnswerLost(ctx, t)
	switch {
	case err != nil:
		return tokenDead, fmt.Errorf("reading what was given out for a refresh token: %w", err)
	case lost:
		return tokenLost, nil
	default:
		return tokenCopy, nil
	}
}

// stateOf judges a refresh token by when it was used first. With replaySeconds of 0 none is taken twice, also where the
// server that took it first has a clock that is ahead of this one's.
func stateOf(t identity.ProgramToken, replaySeconds, nowMs int64) tokenState {
	switch {
	case t.ExpiresAtMs != 0 && t.ExpiresAtMs <= nowMs:
		return tokenDead
	case t.RetiredAtMs != nil, t.UsedAtMs != 0 && replaySeconds == 0:
		return tokenCopy
	case t.UsedAtMs == 0, max(0, nowMs-t.UsedAtMs) < replaySeconds*1000:
		return tokenGood
	default:
		return tokenSpent
	}
}

// narrowed are the scopes of an access token whose program asks for fewer than it has, in the order of the grant. None
// asked for is all of them, and the next renewal may ask for all of them again.
func narrowed(has []string, asked string) ([]string, error) {
	wants := map[string]bool{}
	for _, scope := range strings.Fields(asked) {
		if scope == offlineAccess || scope == openID {
			continue // They belong to the standards, and no service has one of that name.
		}
		if !slices.Contains(has, scope) {
			return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramScopeUnknown,
				"The program asks for more than its person gave it.")
		}
		wants[scope] = true
	}
	if len(wants) == 0 {
		return has, nil
	}
	return slices.DeleteFunc(slices.Clone(has), func(scope string) bool { return !wants[scope] }), nil
}

// endCopied ends the grant of a refresh token that somebody has a copy of, and refuses. The end stays although the
// call is refused, so it has a transaction of its own. The line of the audit list says from which network it came, as that
// is the one trace of whoever has the copy, or of the program that it was taken from.
func (s *Service) endCopied(ctx context.Context, g identity.ProgramGrant, network string) error {
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		// Its answer is not asked for: a grant ends for an account that is suspended, too.
		if _, err := s.d.Holds.HoldAccount(ctx, g.UserID); err != nil {
			return fmt.Errorf("holding the account whose refresh token came twice: %w", err)
		}
		ended, err := s.endThese(ctx, store.ProgramGrantsOf{ID: g.ID}, identity.End{Why: endedRenewalReused}, "")
		if err != nil || len(ended) == 0 {
			return err // Ended before, by another copy or by somebody, and written down then.
		}
		line, err := lineOf(auditReused, g, nil)
		if err != nil {
			return err
		}
		line.IPAddress = network
		if err := s.d.Events.Audit(ctx, line); err != nil {
			return fmt.Errorf("writing to the audit list that a refresh token came twice: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramRenewalReused, renewalDeadSay)
}

// renewalDeadSay is said of every refresh token that gives nothing. A copy gets the same words: whoever has it learns
// not that it was noticed.
const renewalDeadSay = "This token is not good, or not any more. The person has to say yes again."

// renewalDead is the refusal of a refresh token there is none of, or not any more.
func renewalDead() error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramRenewalDead, renewalDeadSay)
}
