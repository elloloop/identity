package ways

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// phoneCode proves a number by a code texted to it, or sent to it in a messaging app.
type phoneCode struct{ s *Service }

func (phoneCode) Way() string { return identity.WayPhoneCode }

// Ask texts a code. The text names the product and binds the code to the product's own domain, so a phone offers the
// code on its pages and on no other. It has no link, so an address to come back to changes nothing.
//
// Where no channel took the text, what the carriers said is in the log alone: it may name the number. That another
// account holds the number is told to whoever proves it, and to nobody before.
func (w phoneCode) Ask(ctx context.Context, a identity.ProofAttempt, st identity.Start) (identity.Asked, error) {
	n, keeps, err := w.s.named(ctx, a, st)
	if err != nil {
		return identity.Asked{}, err
	}
	then, err := w.s.texted(ctx, st, n)
	if err != nil {
		return identity.Asked{}, err
	}
	kind, err := w.s.purpose(ctx, a, n)
	if err != nil {
		return identity.Asked{}, err
	}
	fields, err := w.s.codeFields(ctx, a, kind)
	if err != nil {
		return identity.Asked{}, err
	}
	code, err := newCode()
	if err != nil {
		return identity.Asked{}, err
	}
	a.SecretSHA256 = w.s.digest(ofCode, a.ID, code)
	if a.Challenge, err = keep(challengeFor(keeps)); err != nil {
		return identity.Asked{}, fmt.Errorf("keeping what a code must match: %w", err)
	}

	about := identity.Told{ProjectID: identity.ProjectOf(ctx).ID, Typed: n.Address, Language: st.Language, Fields: fields}
	if err := w.s.sendCode(ctx, a, kind, about, map[string]string{"code": code}); err != nil {
		var refused *identity.Refusal
		if errors.As(err, &refused) && refused.Code == connect.CodeUnavailable {
			return identity.Asked{}, identity.Refuse(connect.CodeUnavailable, refusal.RelayRefused, "A text cannot be sent just now.")
		}
		return identity.Asked{}, err
	}
	return identity.Asked{Attempt: a, Sent: &then}, nil
}

// Check takes the code. It names no account, as for a mailed code. A number proves who has it now, which may be somebody
// else than last year: that is weighed where an account is opened.
func (w phoneCode) Check(_ context.Context, a identity.ProofAttempt, answer identity.Answer) (identity.Proven, error) {
	ch, err := kept[codeChallenge](a)
	if err != nil {
		return identity.Proven{}, err
	}
	if !w.s.matches(a.SecretSHA256, ofCode, a.ID, readCode(answer.Code)) {
		return identity.Proven{}, refuse(refusal.CodeWrong)
	}
	return identity.Proven{Way: identity.WayPhoneCode, Names: []identity.Name{ch.provedBy(identity.KindPhone, a)}}, nil
}

// texted is what the answer to a texted code says, after everything that can be refused without a word about an
// account. Would and Ask both begin with it.
//
// The sender it names is that of the first channel, also when the text goes by the second in the end: which of them
// takes a number would tell something of the number. A text comes under the product's name only where the country of the
// number takes names. Elsewhere it is the account's own number that people see, and that is what they are told to look for.
func (s *Service) texted(ctx context.Context, st identity.Start, n identity.Name) (identity.CodeSent, error) {
	codes, err := s.Senders.CallingCodes(ctx)
	if err != nil {
		return identity.CodeSent{}, fmt.Errorf("reading the countries the project texts: %w", err)
	}
	if !callable(n.Value, codes) {
		return identity.CodeSent{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.PhoneCountryNotAllowed,
			"This product sends no texts to numbers of this country.")
	}
	channels, err := s.Senders.Channels(ctx)
	if err != nil {
		return identity.CodeSent{}, fmt.Errorf("reading the channels of the project's texts: %w", err)
	}
	if len(channels) == 0 {
		return identity.CodeSent{}, identity.Refuse(connect.CodeUnavailable, refusal.WayUnavailable,
			"This product sends no texts just now.")
	}
	from := channels[0].From
	if name := identity.ProjectOf(ctx).Look.TextName; name != "" && channels[0].Name == "sms" && takesName(n.Value) {
		from = name
	}
	return sent(st, n, from, identity.CallerOf(ctx).SID != ""), nil
}

// callable says whether a number is in one of the countries a project sends texts to. No list takes every country. A code
// is compared as text from the front, so "+1" takes every country of the numbering plan it stands for.
func callable(number string, codes []string) bool {
	return len(codes) == 0 ||
		slices.ContainsFunc(codes, func(code string) bool { return strings.HasPrefix(number, code) })
}
