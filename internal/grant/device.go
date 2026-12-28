package grant

import (
	"cmp"
	"context"
	"errors"
	"fmt"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// mostShownTries is how many codes are made for one request before it fails. A code is one of some 25 billion and is
// good for ten minutes, so that a second one that is taken as well says that something else is wrong.
const mostShownTries = 3

// AskByCode takes the request of a program with no browser, and gives it a code to show and one to ask again with
// (RFC 8628). The address to type the code at has no code in it, and there is none that has: a link with a code in it,
// sent by mail, would have somebody say yes to a program on another's desk.
func (s *Service) AskByCode(ctx context.Context, ask Ask, c Credentials) (Codes, error) {
	c.ClientID, c.Network = cmp.Or(c.ClientID, ask.ClientID), cmp.Or(c.Network, ask.Network)
	ask.Network = c.Network
	met, err := s.comes(ctx, claimed(c), c.Network, true)
	if err != nil {
		return Codes{}, err
	}
	if ask.ClientID != "" && ask.ClientID != met.ClientID {
		return Codes{}, wrongProof(whyTwoIDs)
	}
	if err := s.projectLets(ctx, *met, true); err != nil {
		return Codes{}, err
	}
	p, err := s.calling(ctx, c)
	if err != nil {
		return Codes{}, err
	}
	row, err := s.request(ctx, *p, ask)
	if err != nil {
		return Codes{}, err
	}
	poll, kept := newSecret("")
	row.PollSHA256, row.PollSeconds = kept, pollSeconds
	shown, err := s.keepShown(ctx, row, newShown)
	if err != nil {
		return Codes{}, err
	}
	origin, err := s.d.Origins.Of(ctx)
	if err != nil {
		return Codes{}, fmt.Errorf("reading where the project's pages are: %w", err)
	}
	return Codes{
		Shown: shown, Poll: poll, Page: origin + CodePage,
		ExpiresSeconds: requestMs / 1000, EverySeconds: pollSeconds,
	}, nil
}

// keepShown writes a request with a code to show, which made makes, and returns that code. One that another request has
// at this moment is made again.
func (s *Service) keepShown(ctx context.Context, row identity.ProgramRequest, made func() string) (string, error) {
	var err error
	for range mostShownTries {
		shown := made()
		row.ShownSHA256 = digest(shown)
		if err = s.keepRequest(ctx, row); err == nil {
			return shown, nil
		}
		if !isShownTaken(err) {
			return "", err
		}
	}
	return "", fmt.Errorf("making a code that no other request has: %w", err)
}

// isShownTaken says whether a request was not written because another one shows the same code.
func isShownTaken(err error) bool {
	pg, ok := errors.AsType[*pgconn.PgError](err)
	return ok && pg.Code == "23505" && pg.ConstraintName == "program_requests_shown"
}

// Poll answers a program that asks whether its code was typed and answered, and gives it its tokens once it was.
//
// One that asks too soon is told only that, whatever the answer is by then. What it is told while nobody answered is
// most of what is asked here, and no line is written of it.
func (s *Service) Poll(ctx context.Context, c Credentials, code string) (Tokens, error) {
	if !identity.ProjectOf(ctx).Ways.Programs.On {
		return Tokens{}, programsOff()
	}
	p, err := s.calling(ctx, c)
	if err != nil {
		return Tokens{}, err
	}
	r, err := s.d.Requests.ByPoll(ctx, digest(code))
	if err != nil {
		return Tokens{}, fmt.Errorf("reading the request of a code: %w", err)
	}
	if r == nil || r.ClientID != p.ClientID {
		return Tokens{}, codeDead()
	}
	now := s.now()
	_, tooSoon, err := s.d.Requests.Polled(ctx, r.PollSHA256, now)
	if err != nil {
		return Tokens{}, fmt.Errorf("writing down that a code was asked for: %w", err)
	}
	switch {
	case tooSoon:
		return Tokens{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.ProgramCodeTooSoon,
			"Asked too soon. Wait five seconds longer between two questions than before.")
	case r.TradedAtMs != 0:
		return Tokens{}, s.codeCameTwice(ctx, *r)
	case r.Answer == identity.ProgramAnswerNo:
		return Tokens{}, identity.Refuse(connect.CodePermissionDenied, refusal.ProgramCodeDenied, "The person said no.")
	case r.ExpiresAtMs <= now:
		return Tokens{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.ProgramCodeOver, "Nobody answered in time. Ask for a new code.")
	case r.Answer == "":
		return Tokens{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.ProgramCodeWaits, "Nobody has answered yet.")
	}
	return s.begin(ctx, *p, *r, c.Network)
}
