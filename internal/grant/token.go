package grant

import (
	"cmp"
	"context"
	"fmt"
	"strings"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/pkg/jwt"
)

// mostTokenBytes is the longest token that is looked at. None that is made here comes near it.
const mostTokenBytes = 32 * 1024

// held is a token that somebody showed, with the grant it is of.
type held struct {
	Grant identity.ProgramGrant
	// Kind is identity.ProgramRefresh, identity.ProgramByHand, or empty for an access token.
	Kind string
	// Scopes, IssuedAtMs and ExpiresAtMs are the token's own. ExpiresAtMs is 0 where it has no end.
	Scopes      []string
	IssuedAtMs  int64
	ExpiresAtMs int64
}

// find reads a token that somebody shows, of whichever kind, and returns nil for whatever is none of this project's: a
// session's token, another project's, one that ran out, one that was changed. The grant may have ended; the caller looks.
//
// Its beginning says what a token is, and one is looked for as nothing else. So a token for renewal is never taken for
// one to act with, whatever somebody writes in front of it. An error is only that the database could not be read.
func (s *Service) find(ctx context.Context, token string) (*held, error) {
	switch {
	case len(token) > mostTokenBytes:
		return nil, nil //nolint:nilnil // Nil is "no token of a program".
	case strings.HasPrefix(token, identity.ProgramRefreshPrefix):
		return s.findKept(ctx, token, identity.ProgramRefresh)
	case strings.HasPrefix(token, identity.ProgramTokenPrefix):
		return s.findKept(ctx, token, identity.ProgramByHand)
	default:
		return s.findSigned(ctx, token)
	}
}

// findKept reads a token whose digest is kept, if it is of the kind that its beginning says.
func (s *Service) findKept(ctx context.Context, token, kind string) (*held, error) {
	t, err := s.d.Tokens.Get(ctx, digest(token))
	if err != nil {
		return nil, fmt.Errorf("reading a program's token: %w", err)
	}
	if t == nil || t.Kind != kind || (t.ExpiresAtMs != 0 && t.ExpiresAtMs <= s.now()) {
		return nil, nil //nolint:nilnil // As in find.
	}
	g, err := s.d.Grants.Get(ctx, t.GrantID)
	if err != nil {
		return nil, fmt.Errorf("reading the grant of a token: %w", err)
	}
	if g == nil {
		return nil, nil //nolint:nilnil // As in find.
	}
	return &held{Grant: *g, Kind: kind, Scopes: g.Scopes, IssuedAtMs: t.MadeAtMs, ExpiresAtMs: t.ExpiresAtMs}, nil
}

// findSigned reads an access token. What it says has to agree with the grant that it names.
func (s *Service) findSigned(ctx context.Context, token string) (*held, error) {
	issuer, err := s.d.Origins.Of(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading whom a program's token is from: %w", err)
	}
	says, wrong := jwt.VerifyProgramToken(token, s.d.Signer, issuer)
	if wrong != nil {
		return nil, nil //nolint:nilerr,nilnil // As in find: what is wrong with it is nothing that anybody asked.
	}
	g, err := s.d.Grants.Get(ctx, says.Grant)
	if err != nil {
		return nil, fmt.Errorf("reading the grant of a token: %w", err)
	}
	if g == nil || says.Sub != cmp.Or(g.ActsAsUserID, g.UserID) || says.ClientID != g.ClientID ||
		says.Audience != g.Resource || says.Tenant != g.TenantID {
		return nil, nil //nolint:nilnil // As in find.
	}
	return &held{
		Grant: *g, Scopes: strings.Fields(says.Scope), IssuedAtMs: says.IssuedAt * 1000, ExpiresAtMs: says.ExpiresAt * 1000,
	}, nil
}
