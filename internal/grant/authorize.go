package grant

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/grant/document"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
)

// The one kind of answer a program can ask for, and the one kind of challenge (RFC 6749 and RFC 7636).
const (
	answersCode   = "code"
	challengeKind = "S256"
)

// mostState is the longest state that a program gets back, in bytes.
const mostState = 2048

// Authorize takes a program's request for a yes, and says where the browser goes: to the page that asks the person, or
// back to the program with what is wrong. An error is for a page of this service.
//
// Until the program and the address belong together nothing is sent anywhere, as that address may be anybody's. And a
// web address is sent to unasked only where somebody here answers for the program: else whoever has a page of their own
// could make this service send people there with a link that begins with its name.
func (s *Service) Authorize(ctx context.Context, ask Ask) (string, error) {
	p, err := s.comes(ctx, ask.ClientID, ask.Network, false)
	if err != nil {
		return "", err
	}
	redirect, err := redirectOf(*p, ask.RedirectURI, identity.ProjectOf(ctx).Ways.Programs)
	if err != nil {
		return "", err
	}
	switch {
	case !isChallenge(ask.Challenge):
		return "", badAsk("The request has no S256 challenge.")
	case len(ask.State) > mostState || !isText(ask.State):
		return "", badAsk("The state of the request is too long, or is no text.")
	}
	id, err := s.keepAsk(ctx, *p, redirect, ask)
	if err != nil {
		return s.sentBack(ctx, *p, redirect, ask.State, err)
	}
	origin, err := s.d.Origins.Of(ctx)
	if err != nil {
		return "", fmt.Errorf("reading where the project's pages are: %w", err)
	}
	return origin + AskPage + "?" + url.Values{"request_id": {id}}.Encode(), nil
}

// comes returns the program that asks for something, once the project may be asked for it at all: programs are on, the
// network did not ask too often, and there is such a program. byCode is for one that shows a code.
//
// Whether the project takes programs with an address is asked before the address is read, so that nobody has this
// service call a host for nothing.
func (s *Service) comes(ctx context.Context, clientID, network string, byCode bool) (*known, error) {
	settings := identity.ProjectOf(ctx).Ways.Programs
	switch {
	case !settings.On:
		return nil, programsOff()
	case byCode && !settings.Codes:
		return nil, noCodes()
	}
	if err := s.mayAsk(ctx, network); err != nil {
		return nil, err
	}
	if document.IsAddress(clientID) && !slices.Contains(settings.KnownBy, identity.ProgramByAddress) {
		return nil, notHere(whyKnownBy)
	}
	p, err := s.meet(ctx, clientID, network)
	if err != nil {
		return nil, err
	}
	if p == nil || p.ClientID == "" { // The empty id is that of a token made by hand, which asks for nothing.
		return nil, notHere(whyNoProgram)
	}
	return p, nil
}

// projectLets refuses a program that the project lets act nowhere, so that nobody is asked for a yes that would open
// nothing.
func (s *Service) projectLets(ctx context.Context, p known, byCode bool) error {
	said, err := s.d.Words.Of(ctx, p.ClientID)
	if err != nil {
		return fmt.Errorf("reading what was said of a program: %w", err)
	}
	why := programLet(query{
		Program: p, ByStaff: said[""], ByCode: byCode, Visitor: identity.Visitor{Project: identity.ProjectOf(ctx).Ways},
	})
	switch why {
	case "":
		return nil
	case whyByCode:
		return noCodes()
	default:
		return notHere(why)
	}
}

// notHere is the refusal of a program that cannot ask for anything here. why goes to the log alone, so that nobody
// learns what the staff said of it.
func notHere(why string) error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.ProgramUnknown,
		"No such program may act for anybody here.").Of(identity.Whom{Why: why})
}

// noCodes is the refusal of a program that wants to show a code where none is taken.
func noCodes() error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.ProgramGrantTypeOff,
		"This program cannot ask with a code here.").Of(identity.Whom{Why: whyByCode})
}

// badAsk is the refusal of a request that is not made as the standards have it.
func badAsk(say string) error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramAskInvalid, say)
}

// isChallenge says whether a text can be an S256 challenge: 256 bits in the letters of an address, and no other form of
// them.
func isChallenge(text string) bool {
	bits, err := base64.RawURLEncoding.Strict().DecodeString(text)
	return err == nil && len(bits) == 32 && len(text) == base64.RawURLEncoding.EncodedLen(32)
}

// redirectOf returns the address the answer goes to: the one asked for where the program named it, or the only one it
// named where none is asked for.
func redirectOf(p known, asked string, settings identity.ProgramSettings) (string, error) {
	if asked == "" && len(p.RedirectURIs) == 1 {
		asked = p.RedirectURIs[0]
	}
	lead := document.LeadOf(asked)
	switch {
	case lead == document.Nowhere || !document.Matches(p.RedirectURIs, asked):
		return "", identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramRedirectInvalid,
			"The program never named the address that its answer should go to.")
	case p.KnownBy == identity.ProgramByRegistration && lead == document.Web && !settings.RegisteredWeb:
		return "", identity.Refuse(connect.CodeFailedPrecondition, refusal.ProgramAnswerNotHere,
			"A program that registered itself gets its answer only on the computer it runs on.")
	}
	return asked, nil
}

// keepAsk writes down what a program asks for in a person's browser, and returns its id. It refuses what is wrong by the
// program's own doing.
func (s *Service) keepAsk(ctx context.Context, p known, redirect string, ask Ask) (string, error) {
	switch {
	case ask.ResponseType != answersCode:
		return "", badAsk("The response type is not code.")
	case ask.Method != challengeKind:
		return "", badAsk("The challenge is not made with S256.")
	}
	if err := s.projectLets(ctx, p, false); err != nil {
		return "", err
	}
	row, err := s.request(ctx, p, ask)
	if err != nil {
		return "", err
	}
	row.RedirectURI, row.State, row.Challenge = redirect, ask.State, ask.Challenge
	return row.ID, s.keepRequest(ctx, row)
}

// request is the row of what a program asks for: the service, and what it may be given there at most.
func (s *Service) request(ctx context.Context, p known, ask Ask) (identity.ProgramRequest, error) {
	svc, err := s.asked(ctx, ask.Resources)
	if err != nil {
		return identity.ProgramRequest{}, err
	}
	scopes, err := offered(p, svc, ask.Scope)
	if err != nil {
		return identity.ProgramRequest{}, err
	}
	now := s.now()
	return identity.ProgramRequest{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, ClientID: p.ClientID, Resource: svc.Resource,
		Scopes: scopes, AskedFrom: ask.Network, AskedAtMs: now, ExpiresAtMs: now + requestMs, Given: []string{}, Revision: 1,
	}, nil
}

// keepRequest writes a request, unless as many from its network wait for an answer as may.
func (s *Service) keepRequest(ctx context.Context, row identity.ProgramRequest) error {
	written, err := s.d.Requests.InsertWithin(ctx, row, s.d.Limits.Waiting)
	if err != nil {
		return fmt.Errorf("writing down what a program asks for: %w", err)
	}
	if !written {
		return identity.Refuse(connect.CodeResourceExhausted, refusal.ProgramsWaiting,
			"Too many requests from your network wait for an answer. Answer one, or wait ten minutes.")
	}
	return nil
}

// offered is what may be given at most of what a program asks for, before any place has its say. None is
// ProgramScopeUnknown.
func offered(p known, svc service, asked string) ([]string, error) {
	scopes := wanted(svc.Scopes, asked)
	if p.KnownBy == identity.ProgramByApp {
		scopes = within(p.ActsAt, svc.Resource, scopes)
	}
	if len(scopes) == 0 {
		return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramScopeUnknown,
			"The request asks for nothing that this program could be given there.")
	}
	return scopes, nil
}

// sentBack returns the address that tells a program what is wrong, or the error itself where nobody answers for the web
// address it goes to: that one goes to a page of this service.
//
// Whoever is sent back sees nothing of this service, so the line of the refusal is written here.
func (s *Service) sentBack(ctx context.Context, p known, redirect, state string, refused error) (string, error) {
	why, ok := errors.AsType[*identity.Refusal](refused)
	if !ok || WireCode(why.Reason) == "" {
		return "", refused
	}
	trusted, err := s.isAnsweredFor(ctx, p, redirect)
	if err != nil {
		return "", err
	}
	if !trusted {
		return "", refused
	}
	address, err := s.answerAddress(ctx, redirect, state, url.Values{"error": {WireCode(why.Reason)}})
	if err != nil {
		return "", err
	}
	refusal.Log(ctx, observability.LoggerFor(ctx, s.d.Log), refusal.MsgRPC, why.Reason,
		refusal.ProjectID(identity.ProjectOf(ctx).ID), zap.String("client_id", p.ClientID), zap.String("why", why.Whom.Why))
	return address, nil
}

// isAnsweredFor says whether a browser may be sent to an address before its person said anything: to the computer it
// runs on, to an app of the project, and to a program that the staff vouched for.
func (s *Service) isAnsweredFor(ctx context.Context, p known, redirect string) (bool, error) {
	if p.KnownBy == identity.ProgramByApp || document.LeadOf(redirect) == document.ThisComputer {
		return true, nil
	}
	said, err := s.d.Words.Of(ctx, p.ClientID)
	if err != nil {
		return false, fmt.Errorf("reading what was said of a program: %w", err)
	}
	return said[""].Word == identity.ProgramVouched, nil
}

// answerAddress puts an answer into the address of a request, with what the program sent to get back and who answers (RFC
// 9207).
func (s *Service) answerAddress(ctx context.Context, redirect, state string, answer url.Values) (string, error) {
	issuer, err := s.d.Origins.Of(ctx)
	if err != nil {
		return "", fmt.Errorf("reading where the project's pages are: %w", err)
	}
	whole := url.Values{}
	maps.Copy(whole, answer)
	whole.Set("iss", issuer)
	if state != "" {
		whole.Set("state", state)
	}
	address, err := document.WithAnswer(redirect, whole)
	if err != nil {
		return "", fmt.Errorf("writing the address of an answer: %w", err)
	}
	return address, nil
}
