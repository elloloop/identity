package grant

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// mostRequestID is the longest client_request_id, in bytes.
const mostRequestID = 128

// Make makes a token that a person gives a program by hand, and returns it once. It is a grant like any other, with an
// end that is always there.
//
// Sent again with the same ClientRequestID it returns the grant that was made, and no token: that was shown once.
func (s *Service) Make(ctx context.Context, m HandMade) (grant ShownGrant, token string, err error) {
	if err := s.mayAskByHand(ctx, m); err != nil {
		return ShownGrant{}, "", err
	}
	grant, there, err := s.madeBefore(ctx, m)
	if there || err != nil {
		return grant, "", err
	}
	token, kept := newSecret(identity.ProgramTokenPrefix)
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		grant, there, err = s.makeByHand(ctx, m, kept)
		return err
	})
	if err != nil {
		// Of one request that came twice at the same moment the table takes one. The other finds that one's grant now,
		// and has the same answer as if it had come later.
		if earlier, there, err := s.madeBefore(ctx, m); there {
			return earlier, "", err
		}
		return ShownGrant{}, "", err
	}
	if there {
		return grant, "", nil
	}
	return grant, token, nil
}

// mayAskByHand refuses what no token is made for, whoever asks: the switches of the project, and what the request
// itself says.
func (s *Service) mayAskByHand(ctx context.Context, m HandMade) error {
	settings := identity.ProjectOf(ctx).Ways.Programs
	switch {
	case !settings.On:
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.ProgramsOff, "no program may act for anybody here")
	case !settings.TokensByHand:
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.ProgramTokenOff, "nobody makes tokens by hand here")
	case !isRequestID(m.ClientRequestID):
		return identity.Refuse(connect.CodeInvalidArgument, refusal.RequestIDInvalid,
			"client_request_id: at most 128 bytes, and no control character")
	case !plainText(m.Name, mostNameRunes, false):
		return identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramTokenNameInvalid,
			"name: 1 to 100 characters that can be shown, on one line, with no space around them")
	case !isText(m.Resource):
		return noService("resource is no service of this project")
	case !isText(m.TenantID), !isText(m.ActsAsUserID):
		return identity.Refuse(connect.CodePermissionDenied, refusal.ProgramNotLet, "this program may not act there")
	}
	svc, err := s.serviceAt(ctx, m.Resource)
	if err != nil {
		return err
	}
	if svc == nil {
		return noService("resource is no service of this project")
	}
	return nil
}

// isRequestID says whether a client_request_id is one that a table keeps. None at all is one, too.
func isRequestID(id string) bool {
	return len(id) <= mostRequestID && utf8.ValidString(id) && !strings.ContainsFunc(id, unicode.IsControl)
}

// madeBefore returns the grant that the caller made with the same ClientRequestID, live or ended, as it is now. there says
// that there is one. Where that one was asked for something else, it comes with a refusal.
func (s *Service) madeBefore(ctx context.Context, m HandMade) (grant ShownGrant, there bool, err error) {
	g, err := s.d.Grants.OfRequest(ctx, identity.CallerOf(ctx).UserID, m.ClientRequestID)
	if err != nil {
		return ShownGrant{}, false, fmt.Errorf("reading what a request made before: %w", err)
	}
	if g == nil {
		return ShownGrant{}, false, nil
	}
	if !isSameAsked(*g, m) {
		return ShownGrant{}, true, identity.Refuse(connect.CodeAlreadyExists, refusal.RequestIDReused,
			"client_request_id was used for another request")
	}
	grant, err = s.showOne(ctx, *g)
	return grant, true, err
}

// isSameAsked says whether a grant is what this asks for. The end is not compared: the one of the grant is as late as the
// place let it be, which need not be what was asked for.
func isSameAsked(g identity.ProgramGrant, m HandMade) bool {
	return g.Name == m.Name && g.Resource == m.Resource && g.TenantID == m.TenantID && g.ActsAsUserID == m.ActsAsUserID &&
		slices.Equal(slices.Sorted(slices.Values(g.Scopes)), slices.Sorted(slices.Values(m.Scopes)))
}

// showOne is one grant in the caller's language, also when it ended.
func (s *Service) showOne(ctx context.Context, g identity.ProgramGrant) (ShownGrant, error) {
	one, err := s.showEach(ctx, []identity.ProgramGrant{g}, identity.CallerOf(ctx).Language)
	if err != nil {
		return ShownGrant{}, err
	}
	return one[0], nil
}

// makeByHand is the transaction of Make. kept is the digest of the new token. there says that the same request was here
// before, and that nothing was made.
//
// Everything that lets the token be made is asked under the locks, so that whatever takes it away at the same moment is
// either seen here, or finds the grant.
func (s *Service) makeByHand(ctx context.Context, m HandMade, kept []byte) (grant ShownGrant, there bool, err error) {
	caller := identity.CallerOf(ctx)
	where := at{UserID: caller.UserID, TenantID: m.TenantID, ActorID: m.ActsAsUserID}
	_, svc, err := s.hold(ctx, where, "", m.Resource)
	if err != nil {
		return ShownGrant{}, false, err
	}
	if err := s.holdSession(ctx); err != nil {
		return ShownGrant{}, false, err
	}
	// Two calls of one person hold the account together. So the second waits here, and finds and counts what the first made.
	if err := s.d.Grants.Adding(ctx, where.UserID); err != nil {
		return ShownGrant{}, false, fmt.Errorf("waiting for another grant of somebody: %w", err)
	}
	grant, there, err = s.madeBefore(ctx, m)
	if there || err != nil {
		return grant, there, err
	}
	g, err := s.judgedByHand(ctx, m, where, svc)
	if err != nil {
		return ShownGrant{}, false, err
	}
	if err := s.d.Grants.Insert(ctx, g); err != nil {
		return ShownGrant{}, false, fmt.Errorf("keeping a grant made by hand: %w", err)
	}
	if err := s.d.Tokens.Insert(ctx, identity.ProgramToken{
		SHA256: kept, ProjectID: g.ProjectID, GrantID: g.ID, Kind: identity.ProgramByHand, MadeAtMs: g.MadeAtMs, ExpiresAtMs: g.EndsAtMs,
	}); err != nil {
		return ShownGrant{}, false, fmt.Errorf("keeping a token made by hand: %w", err)
	}
	grant, err = s.showOne(ctx, g)
	if err != nil {
		return ShownGrant{}, false, err
	}
	return grant, false, s.noteConnected(ctx, g, grant.Program, grant.Service, grant.ActsAs)
}

// judgedByHand is the grant that a token made by hand gets now, or the refusal. The caller holds everything it hangs on.
func (s *Service) judgedByHand(ctx context.Context, m HandMade, where at, svc service) (identity.ProgramGrant, error) {
	who, err := s.whoIs(ctx, where.UserID)
	if err != nil {
		return identity.ProgramGrant{}, err
	}
	j, err := s.here(ctx, known{}, svc, where, who, scopesOf(svc), false, true)
	if err != nil {
		return identity.ProgramGrant{}, err
	}
	if j, err = strongly(s.door, j); err != nil {
		return identity.ProgramGrant{}, err
	}
	if err := s.notLet(ctx, j); err != nil {
		return identity.ProgramGrant{}, err
	}
	scopes, err := chosen(j.verdict.Scopes, m.Scopes)
	if err != nil {
		return identity.ProgramGrant{}, err
	}
	now := s.now()
	ends, err := endsAt(cmp.Or(m.EndsAtMs, now+byHandUsualMs), j.LongestSeconds, now)
	if err != nil {
		return identity.ProgramGrant{}, err
	}
	live, err := s.d.Grants.CountOf(ctx, where.UserID)
	if err != nil {
		return identity.ProgramGrant{}, fmt.Errorf("counting what somebody's programs were given: %w", err)
	}
	if live >= identity.ProjectOf(ctx).Ways.Programs.MostGrants {
		return identity.ProgramGrant{}, tooManyGrants()
	}
	proofs, err := writeProofs(j.Visitor.Proofs)
	if err != nil {
		return identity.ProgramGrant{}, err
	}
	return identity.ProgramGrant{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: where.UserID, TenantID: where.TenantID,
		ActsAsUserID: where.ActorID, Name: m.Name, Resource: svc.Resource, Scopes: scopes, Proofs: proofs, MadeAtMs: now,
		MadeFrom: identity.CallerOf(ctx).Network, ClientRequestID: m.ClientRequestID, EndsAtMs: ends,
	}, nil
}

// strongly adds to what the place asks an unlocked passkey or two steps of the last recent_seconds, as the answer has a
// token in it that works without its person. It asks for all of it at once, by the ways that the place takes: in the own
// space the person's own, and in a company those of its rule.
func strongly(d door.Door, j judged) (judged, error) {
	if j.State != Open && j.State != MoreProof {
		return j, nil
	}
	missing := d.OwnStrong(j.Visitor)
	if j.TenantID != "" {
		rule, err := ruleOf(j.query)
		if err != nil {
			return judged{}, fmt.Errorf("reading the rule of a company for a token made by hand: %w", err)
		}
		missing = d.CompanyStrong(atDoor(rule, j.query))
	}
	if len(missing) > 0 {
		j.State, j.Missing, j.Why = MoreProof, missing, whyProof
	}
	return j, nil
}
