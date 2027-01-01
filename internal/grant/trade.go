package grant

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// Why a code is not for whoever trades it: a word for the log alone.
const (
	whyOtherProgram  = "code_of_another_program"
	whyOtherAddress  = "code_for_another_address"
	whyOtherVerifier = "verifier_does_not_solve"
	whyOtherService  = "code_for_another_service"
)

// errTradedBefore ends the transaction of a trade whose code was traded already. Nothing of it stays, and the grant is
// ended in a transaction of its own after it.
var errTradedBefore = errors.New("grant: the code was traded before")

// Trade gives a program its tokens for the code that its person's browser brought back.
//
// A code that does not belong to the program, the address or the challenge is refused and stays good: whoever saw it on
// its way can neither use it nor spoil it. One that all belongs to and that comes a second time ends the grant, as one
// of the two has a copy (RFC 6749, 4.1.2).
func (s *Service) Trade(ctx context.Context, c Credentials, code, redirect, verifier string, resources []string) (Tokens, error) {
	if !identity.ProjectOf(ctx).Ways.Programs.On {
		return Tokens{}, programsOff()
	}
	p, err := s.calling(ctx, c)
	if err != nil {
		return Tokens{}, err
	}
	r, err := s.d.Requests.ByTrade(ctx, digest(code))
	if err != nil {
		return Tokens{}, fmt.Errorf("reading the request of a code: %w", err)
	}
	if r == nil {
		return Tokens{}, codeDead()
	}
	if why := belongs(*r, p.ClientID, redirect, verifier, resources); why != "" {
		return Tokens{}, identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramTradeInvalid,
			"This code is not for this program, or it was asked for in another way.").Of(identity.Whom{Why: why})
	}
	switch {
	case r.TradedAtMs != 0:
		return Tokens{}, s.codeCameTwice(ctx, *r)
	case r.ExpiresAtMs <= s.now():
		return Tokens{}, codeDead()
	}
	return s.begin(ctx, *p, *r, c.Network)
}

// belongs says why a code is not for whoever trades it, or "". The address is compared as it was asked with, byte for
// byte, also its port.
func belongs(r identity.ProgramRequest, clientID, redirect, verifier string, resources []string) string {
	switch {
	case r.ClientID != clientID:
		return whyOtherProgram
	case r.RedirectURI == "" || r.RedirectURI != redirect:
		return whyOtherAddress
	case !solves(r.Challenge, verifier):
		return whyOtherVerifier
	case !isOnly(resources, r.Resource):
		return whyOtherService
	default:
		return ""
	}
}

// isOnly says whether a program that already has its yes names the service of that yes and no other. It may name none, and
// one that is sent empty is none (RFC 6749, 3.1).
func isOnly(resources []string, resource string) bool {
	return !slices.ContainsFunc(resources, func(named string) bool { return named != "" && named != resource })
}

// begin makes the grant of a yes, with its first tokens. Everything that let the person say yes is asked once more under
// the locks, so that a place that ended in the seconds between gives nothing.
//
// The tokens are signed before the transaction: a signer that does not answer spends no code.
func (s *Service) begin(ctx context.Context, p known, r identity.ProgramRequest, network string) (Tokens, error) {
	g := granted(r, identity.NewID())
	j, err := s.kept(ctx, g, network)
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
	refresh, kept := newSecret(identity.ProgramRefreshPrefix)
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error { return s.writeGrant(ctx, r, g, kept, network) })
	switch {
	case errors.Is(err, errTradedBefore):
		return Tokens{}, s.codeCameTwice(ctx, r)
	case err != nil:
		return Tokens{}, err
	}
	s.seen(ctx, p.ClientID)
	return Tokens{Access: access, Seconds: seconds, Refresh: refresh, Scopes: f.Scopes}, nil
}

// writeGrant is the transaction of begin. r is the request as it was read, and g the grant that comes of it; refresh is
// the digest of its first refresh token.
//
// Whatever takes the right away at the same moment is either seen here, or finds the grant and ends it.
func (s *Service) writeGrant(ctx context.Context, r identity.ProgramRequest, g identity.ProgramGrant, refresh []byte, network string) error {
	where := at{UserID: g.UserID, TenantID: g.TenantID, ActorID: g.ActsAsUserID}
	if _, _, err := s.hold(ctx, where, g.ClientID, g.Resource); err != nil {
		return err
	}
	is, err := s.d.Requests.Lock(ctx, r.ID)
	if err != nil {
		return fmt.Errorf("holding the request of a code: %w", err)
	}
	now := s.now() // Another trade may have been waited for.
	switch {
	case is == nil:
		return codeDead()
	case is.TradedAtMs != 0:
		return errTradedBefore
	case is.Answer != identity.ProgramAnswerYes, is.Revision != r.Revision, is.ExpiresAtMs <= now:
		return codeDead()
	}
	j, err := s.kept(ctx, g, network)
	if err != nil {
		return err
	}
	if err := s.notLet(ctx, j); err != nil {
		return err
	}
	// Two trades of one person hold the account together. So the second waits here, and counts what the first made.
	if err := s.d.Grants.Adding(ctx, g.UserID); err != nil {
		return fmt.Errorf("waiting for another grant of somebody: %w", err)
	}
	live, err := s.d.Grants.CountOf(ctx, g.UserID)
	if err != nil {
		return fmt.Errorf("counting what somebody's programs were given: %w", err)
	}
	if live >= identity.ProjectOf(ctx).Ways.Programs.MostGrants {
		return tooManyGrants()
	}
	if err := s.d.Grants.Insert(ctx, g); err != nil {
		return fmt.Errorf("keeping a grant: %w", err)
	}
	if err := s.d.Tokens.Insert(ctx, identity.ProgramToken{
		SHA256: refresh, ProjectID: g.ProjectID, GrantID: g.ID, Kind: identity.ProgramRefresh, MadeAtMs: now, ExpiresAtMs: g.EndsAtMs,
		IssuedFor: []byte{}, // It is the first, and was given out for no other.
	}); err != nil {
		return fmt.Errorf("keeping a refresh token: %w", err)
	}
	if err := s.d.Requests.Traded(ctx, r.ID, g.ID, now); err != nil {
		return fmt.Errorf("writing down that a code was traded: %w", err)
	}
	made, err := s.showOne(ctx, g)
	if err != nil {
		return err
	}
	return s.noteConnected(ctx, g, made.Program, made.Service, made.ActsAs)
}

// granted is the grant that a yes becomes. It is made at the moment of the answer, as its proofs are of that moment.
func granted(r identity.ProgramRequest, id string) identity.ProgramGrant {
	return identity.ProgramGrant{
		ID: id, ProjectID: r.ProjectID, UserID: r.UserID, TenantID: r.TenantID, ActsAsUserID: r.ActsAsUserID,
		ClientID: r.ClientID, Resource: r.Resource, Scopes: r.Given, ByCode: isTyped(r), Proofs: r.Proofs,
		MadeAtMs: r.AnsweredAtMs, MadeFrom: r.AnsweredFrom, EndsAtMs: r.EndsAtMs,
	}
}

// codeCameTwice ends the grant of a code that was traded before, and refuses. The end stays although the call is refused,
// so it has a transaction of its own. A grant that ended before stays as it is.
func (s *Service) codeCameTwice(ctx context.Context, r identity.ProgramRequest) error {
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		// Its answer is not asked for: a grant ends for an account that is suspended, too.
		if _, err := s.d.Holds.HoldAccount(ctx, r.UserID); err != nil {
			return fmt.Errorf("holding the account whose code came twice: %w", err)
		}
		is, err := s.d.Requests.Get(ctx, r.ID) // r may have been read before the other trade was over.
		if err != nil {
			return fmt.Errorf("reading the request of a code: %w", err)
		}
		if is == nil || is.GrantID == "" {
			return nil
		}
		_, err = s.endThese(ctx, store.ProgramGrantsOf{ID: is.GrantID}, identity.End{Why: endedCodeReused}, "")
		return err
	})
	if err != nil {
		return err
	}
	return identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramCodeReused, codeDeadSay)
}

// codeDeadSay is said of every code that gives nothing, so that nobody learns from it whether somebody else used it.
const codeDeadSay = "This code is not good, or not any more."

// codeDead is the refusal of a code there is none of, or not any more.
func codeDead() error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramCodeDead, codeDeadSay)
}

// seen writes down that a program acts for somebody now. That is after the transaction which gave it tokens, and never in
// it: that one holds the program's row together with others, and two that both wrote it then would wait for each other.
//
// The tokens are made by then, so what cannot be written is only logged. The next use writes it.
func (s *Service) seen(ctx context.Context, clientID string) {
	if err := s.d.Programs.Used(ctx, clientID, s.now(), seenEveryMs); err != nil {
		observability.LoggerFor(ctx, s.d.Log).Warn("program_use_not_written",
			refusal.ProjectID(identity.ProjectOf(ctx).ID), zap.String("client_id", clientID), zap.Error(err))
	}
}
