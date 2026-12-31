package message

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/email"
)

// SayNoMail refuses what needs a mail where none can be sent. The console page looks for it.
const SayNoMail = "No mail can be sent here."

// Ready says whether a kind could be sent now: whether the project has a relay, an address to send under, and for a
// link a page to lead to. A call that makes something worth a message asks it first, so that it does not make what
// cannot arrive.
//
// It depends on the project alone and never on an address, so its answer tells nothing of who has an account.
func (s *Service) Ready(ctx context.Context, kind string) error {
	what, err := kindOf(kind)
	if err != nil {
		return err
	}
	_, _, err = s.ready(ctx, what)
	return err
}

// ready is what Ready answers, with the address mail leaves under now and whose account carries the message. A text
// leaves under no address.
func (s *Service) ready(ctx context.Context, kind identity.MessageKind) (address, whose string, err error) {
	look := identity.ProjectOf(ctx).Look
	if kind.Channel == byText {
		if whose, err = s.TextsFrom(ctx); err != nil {
			return "", "", err
		}
		if whose == FromNone {
			return "", "", notSetUp(byText)
		}
	} else {
		if address, whose, err = s.InUse(ctx); err != nil {
			return "", "", err
		}
		if address == "" {
			return "", "", notSetUp(byMail)
		}
	}
	if slices.Contains(kind.Required, "link") && look.LinkBase == "" {
		return "", "", identity.Refuse(connect.CodeFailedPrecondition, refusal.LinkBaseMissing,
			"The project names no address for the links in its messages.")
	}
	if look.Name == "" {
		return "", "", identity.Refuse(connect.CodeFailedPrecondition, refusal.LookNameMissing,
			"The project has no name to show in its messages.")
	}
	return address, whose, nil
}

// notSetUp refuses a message the project has nothing to send with.
func notSetUp(channel string) *identity.Refusal {
	if channel == byText {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.TextNotSetUp, "No text can be sent here.")
	}
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.MailNotSetUp, SayNoMail)
}

// unreachable refuses a message to an address that mail came back from, and says when it is tried again.
func unreachable(untilMs int64) *identity.Refusal {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.AddressUnreachable,
		"Mail to this address came back. Try again later, or use another address.").
		With(&identitypb.AddressUnreachableDetails{TryAgainAt: timestamppb.New(time.UnixMilli(untilMs))})
}

// Now sends one message to the address that was typed, while the caller waits. secret holds the code or the token of
// the link, which are in what leaves and nowhere else. It returns the row that says it went, which a later report of
// the relay finds by its id.
//
// Call it after the transaction that made the code or the token has committed. It waits for the relay, and a
// transaction must not. No try is repeated: whoever waits asks again.
//
// An address that mail came back from is refused, and nothing is sent. Whoever may not learn that from the answer is
// the caller's to decide.
func (s *Service) Now(ctx context.Context, kind string, about identity.Told, secret map[string]string) (identity.Outgoing, error) {
	what, err := kindOf(kind)
	if err != nil {
		return identity.Outgoing{}, err
	}
	switch {
	case what.GoesTo != identity.ToTyped:
		return identity.Outgoing{}, fmt.Errorf("sending %s at once: it goes to %q, and is kept until it is sent", kind, what.GoesTo)
	case about.Typed == "":
		return identity.Outgoing{}, fmt.Errorf("sending %s at once: no address is named", kind)
	case store.Inside(ctx):
		return identity.Outgoing{}, fmt.Errorf("sending %s at once: a transaction would wait for the relay", kind)
	}
	address, whose, err := s.ready(ctx, what)
	if err != nil {
		return identity.Outgoing{}, err
	}
	digest, bad, err := s.knownAgainst(ctx, about.Typed)
	if err != nil {
		return identity.Outgoing{}, err
	}
	now := s.now()
	if ok, untilMs := goes(what, bad, 0, now); !ok {
		return identity.Outgoing{}, unreachable(untilMs)
	}
	fields, err := s.fieldsNow(ctx, what, about, now)
	if err != nil {
		return identity.Outgoing{}, err
	}

	// The row names no event: whoever asks for the same thing again gets another message, with a row of its own.
	m := identity.Outgoing{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, Kind: kind, Channel: what.Channel,
		UserID: about.UserID, TenantID: about.TenantID, ToAddress: about.Typed, ToDigest: digest, ToDomain: domainOf(about.Typed),
		Language: about.Language, Fields: fields, SentFrom: address, CreatedAtMs: now, NextTryAtMs: now,
	}
	d, err := s.Words.Draw(ctx, m, secret)
	if err != nil {
		return identity.Outgoing{}, fmt.Errorf("drawing %s: %w", kind, err)
	}
	return s.handOver(ctx, m, d, whose, secret)
}

// fieldsNow are the values of a message to the address that was typed. "name" is never filled in here: whoever reads
// that address may not be whoever has the account. The words of a text use none of the others.
//
// Which browser asked is kept and said only where the reader may have asked themselves.
func (s *Service) fieldsNow(ctx context.Context, kind identity.MessageKind, about identity.Told, at int64) (json.RawMessage, error) {
	values := make(map[string]string, len(about.Fields)+3)
	maps.Copy(values, about.Fields)
	if kind.Channel == byMail {
		if values["tenant"] == "" {
			tenant, err := s.tenantName(ctx, about.TenantID)
			if err != nil {
				return nil, err
			}
			values["tenant"] = tenant
		}
		if caller := identity.CallerOf(ctx); values["asked_from"] == "" && mayHaveAsked(kind, about, caller) {
			values["asked_from"] = browserOf(caller)
		}
		if values["asked_at"] == "" {
			values["asked_at"] = strconv.FormatInt(at, 10)
		}
	}
	maps.DeleteFunc(values, func(_, value string) bool { return value == "" })
	fields, err := json.Marshal(values)
	if err != nil {
		return nil, fmt.Errorf("writing the values of a message: %w", err)
	}
	return fields, nil
}

// mayHaveAsked says whether whoever reads a message to a typed address may be who asked for it: a code is always for
// whoever typed the address, and anybody who is not signed in may be the reader. An invitation, and a link that an admin
// has sent, are asked for by somebody else, and which browser an admin uses is nobody's news.
func mayHaveAsked(kind identity.MessageKind, about identity.Told, caller identity.Caller) bool {
	switch {
	case slices.Contains(kind.Required, "code"):
		return true
	case caller.Credential != "":
		return false
	default:
		return caller.UserID == "" || caller.UserID == about.UserID
	}
}

// Post hands one message that is drawn already to the relay while the caller waits, and keeps the row that says it
// went. It refuses every address that mail came back from, whatever the kind: a test that cannot arrive is of no use
// to whoever looks for it. A test of a text goes by "sms" alone, as a message app takes a code and no words.
func (s *Service) Post(ctx context.Context, m identity.Outgoing, d identity.Drawn) error {
	what, err := kindOf(m.Kind)
	if err != nil {
		return err
	}
	if store.Inside(ctx) {
		return fmt.Errorf("sending %s at once: a transaction would wait for the relay", m.Kind)
	}
	_, whose, err := s.ready(ctx, what)
	if err != nil {
		return err
	}
	digest, bad, err := s.knownAgainst(ctx, m.ToAddress)
	if err != nil {
		return err
	}
	now := s.now()
	if untilMs := cameBackUntil(bad, now); untilMs > 0 {
		return unreachable(untilMs)
	}

	if m.ID == "" {
		m.ID = identity.NewID()
	}
	m.ProjectID, m.Channel = identity.ProjectOf(ctx).ID, what.Channel
	m.ToDigest, m.ToDomain = digest, domainOf(m.ToAddress)
	m.CreatedAtMs, m.NextTryAtMs = now, now
	_, err = s.handOver(ctx, m, d, whose, nil)
	return err
}

// handOver is what Now and Post share: hand it over, then keep that it went. whose is whose account carries it.
//
// A message the relay took has gone, whatever happens to its row. So the call succeeds where the row cannot be kept,
// and a report of the relay for it will find nothing.
//
// A mail names whom it is from. A text need not: without a name it leaves under the number of the account.
func (s *Service) handOver(ctx context.Context, m identity.Outgoing, d identity.Drawn, whose string, secret map[string]string) (identity.Outgoing, error) {
	if d.From == "" && m.Channel == byMail {
		return identity.Outgoing{}, notSetUp(byMail)
	}
	project := identity.ProjectOf(ctx)
	log := observability.LoggerFor(ctx, s.Log).With(zap.String("project_id", project.ID), zap.String("kind", m.Kind),
		zap.String("message_id", m.ID))

	err := s.reach(under(ctx, whose), m, d, secret["code"])
	switch {
	case errors.Is(err, email.ErrNoMailbox):
		untilMs, markErr := s.noMailbox(ctx, m, said(err, secret))
		if markErr != nil {
			return identity.Outgoing{}, markErr
		}
		log.Info("message_came_back")
		return identity.Outgoing{}, unreachable(untilMs)
	case errors.Is(err, errNoChannel):
		return identity.Outgoing{}, notSetUp(m.Channel)
	case err != nil:
		log.Warn("message_refused_by_relay", zap.String("said", said(err, secret)))
		return identity.Outgoing{}, identity.Refuse(connect.CodeUnavailable, refusal.RelayRefused,
			"The message could not be sent just now. Try again in a moment.")
	}

	// Whom it went to and whom its words named stay in no row.
	m.ToAddress, m.Fields = "", json.RawMessage(`{}`)
	m.SentAtMs, m.SentFrom, m.Language, m.Tries = s.now(), d.From, d.Language, 1
	writing, done := toWrite(ctx)
	defer done()
	added, err := s.Outgoing.Add(writing, m)
	if err == nil && !added {
		err = errors.New("the row is there already")
	}
	if err != nil {
		log.Error("message_unkept", zap.Error(err))
		s.Meters.unkept(ctx, project, m.Kind, whose)
	}
	s.Meters.sent(ctx, project, m.Kind, whose)
	return m, nil
}

// reach hands a message to whoever carries its channel, and waits as long as somebody who waits for a code does.
func (s *Service) reach(ctx context.Context, m identity.Outgoing, d identity.Drawn, code string) error {
	ctx, cancel := context.WithTimeout(ctx, reachFor)
	defer cancel()
	if m.Channel == byText {
		return s.sendText(ctx, m, d, code)
	}
	return s.Mail.Send(ctx, letter(m, d))
}

// noMailbox keeps that there is no such mailbox, in a transaction of its own, and returns until when nothing is sent
// there.
func (s *Service) noMailbox(ctx context.Context, m identity.Outgoing, words string) (untilMs int64, err error) {
	writing, done := toWrite(ctx)
	defer done()
	err = s.DB.InTx(writing, func(ctx context.Context) error {
		untilMs, err = s.cannotReach(ctx, m, Bounced, words)
		return err
	})
	return untilMs, err
}

// toWrite is ctx for writing down what a relay said. The message has gone or come back by then, so whoever waited for
// it and went away does not end it.
func toWrite(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), writesFor)
}

// Unreachable says until when mail to an address is not sent, or 0 where nothing is known against it. Somebody who
// marked mail as unwanted still gets what they ask for, so that is 0 too.
func (s *Service) Unreachable(ctx context.Context, address string) (untilMs int64, err error) {
	_, bad, err := s.knownAgainst(ctx, address)
	if err != nil {
		return 0, err
	}
	return cameBackUntil(bad, s.now()), nil
}

// cameBackUntil is until when an address counts as one that mail comes back from, and 0 where it does not now.
func cameBackUntil(bad *identity.Undeliverable, nowMs int64) int64 {
	if bad == nil || bad.Reason != Bounced || bad.UntilMs <= nowMs {
		return 0
	}
	return bad.UntilMs
}

// knownAgainst returns what is known against an address, nil for nothing, and the digest the address is kept under.
func (s *Service) knownAgainst(ctx context.Context, address string) (digest []byte, bad *identity.Undeliverable, err error) {
	digests, err := s.digestsOf(ctx, address)
	if err != nil {
		return nil, nil, err
	}
	bad, err = s.Undeliverable.Of(ctx, identity.ProjectOf(ctx).ID, digests)
	if err != nil {
		return nil, nil, fmt.Errorf("reading whether mail reaches an address: %w", err)
	}
	return digests[0], bad, nil
}

// Sends says whether the project can send mail at all, so that a way that needs it is offered only then.
func (s *Service) Sends(ctx context.Context) (bool, error) {
	address, _, err := s.InUse(ctx)
	if err != nil {
		return false, err
	}
	return address != "", nil
}
