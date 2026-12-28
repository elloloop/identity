package proof

import (
	"context"
	"errors"
	"fmt"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
)

// offError is a refusal of what was proved because of how the project, or a company's sign-in, is set now. The proof ends
// with it.
type offError struct{ refusal *identity.Refusal }

func (e *offError) Error() string { return e.refusal.Error() }
func (e *offError) Unwrap() error { return e.refusal }

// off marks a refusal as one that ends the proof. Any other error stays as it is.
func off(err error) error {
	var no *identity.Refusal
	if errors.As(err, &no) {
		return &offError{refusal: no}
	}
	return err
}

// stillOn refuses a proof that would not be begun any more, with the reason StartProof has for it now: its way, its
// provider or the country of its number was turned off since, or the company on the domain takes another way. Whoever turns
// a way off may do so because somebody misuses it, so it stops at once and not after the last proof that was open.
//
// It is asked before the answer is looked at, so it says nothing of whether that is right. The proof ends, and every one
// that follows the step that was refused. Turned on again, the way takes a new proof.
func (s *Service) stillOn(ctx context.Context, id string) error {
	chain, _, err := s.seen(ctx, id)
	if err != nil {
		return err
	}
	for i, st := range chain {
		err := s.wouldBegin(ctx, st)
		if err == nil || isDown(err) {
			// What cannot be sent or asked just now was sent already.
			continue
		}
		var no *identity.Refusal
		if !errors.As(err, &no) {
			return err
		}
		if err := s.end(ctx, chain[i:]); err != nil {
			return err
		}
		observability.LoggerFor(ctx, s.Log).Info("proof_turned_off",
			zap.String("way", st.attempt.Way), zap.String("attempt_id", id), zap.String("reason", string(no.Reason)))
		return no
	}
	return nil
}

// wouldBegin asks the settings again that StartProof asked for a step. It sends nothing and writes nothing.
func (s *Service) wouldBegin(ctx context.Context, st step) error {
	a, ways := st.attempt, identity.ProjectOf(ctx).Ways
	if !allows(ways, a.Way) {
		return wayOff()
	}
	again := identity.Start{Use: a.Use, Way: a.Way, RedirectURI: st.kept.ReturnTo}
	switch a.Way {
	case identity.WayEmailCode, identity.WayPhoneCode:
		if _, err := s.Codes.Would(ctx, again, identity.Name{Kind: a.Kind, Value: a.Value, Source: a.Source}); err != nil {
			return err
		}
	case identity.WayProvider:
		prover, ok := s.provers[a.Way]
		if !ok {
			return fmt.Errorf("nothing begins a proof of the way %q", a.Way)
		}
		// Only a sign-in that came back to this server's own page has an answer kept until its app redeems it.
		again.Provider, again.OwnPage = a.Source, len(st.kept.Hosted) > 0
		if _, err := prover.Ask(ctx, a, again); err != nil {
			return err
		}
	case identity.WayCompany:
		if !ways.CompanySignIn {
			return identity.Refuse(connect.CodeFailedPrecondition, refusal.ConnectionNotAllowed,
				"This product does not let companies use a sign-in of their own.")
		}
		// Whether this one sign-in is still on is for its prover, which looks at that with every answer. One that was
		// answered already and waits for something else is never shown to it again.
		if a.ProvedAtMs > 0 {
			if err := s.stillSpeaks(ctx, st); err != nil {
				return err
			}
		}
	}
	if st.kept.Domain == "" {
		return nil
	}
	controller, err := s.Rules.Controller(ctx, st.kept.Domain)
	if err != nil {
		return fmt.Errorf("reading whose a domain is: %w", err)
	}
	if controller == nil {
		return nil
	}
	return s.companyTakes(ctx, *controller, a.Way, a.Source)
}

// stillSpeaks refuses what a company's own sign-in proved, where that sign-in is not on any more, has another provider
// now, or does not speak for the domain of the address any more.
func (s *Service) stillSpeaks(ctx context.Context, st step) error {
	address := addressOf([]step{st})
	if address == nil {
		return errors.New("a company's own sign-in proved no address")
	}
	on, err := s.Connections.For(ctx, address.Domain)
	if err != nil {
		return fmt.Errorf("reading the company's sign-in for a domain: %w", err)
	}
	sinceMs, err := s.OwnSignIns.ProviderSince(ctx, st.proven.Source)
	if err != nil {
		return fmt.Errorf("reading since when a company's sign-in is as it is: %w", err)
	}
	if on == nil || on.ID != st.proven.Source || sinceMs > st.attempt.ProvedAtMs {
		return identity.Refuse(connect.CodeAborted, refusal.ConnectionChanged,
			"The company's sign-in was changed in the meantime. Begin again.")
	}
	return nil
}

// end ends proofs that nothing may be done with any more.
func (s *Service) end(ctx context.Context, chain []step) error {
	ids := make([]string, 0, len(chain))
	for _, st := range chain {
		ids = append(ids, st.attempt.ID)
	}
	if _, err := s.Attempts.End(ctx, identity.ProjectOf(ctx).ID, ids, s.now()); err != nil {
		return fmt.Errorf("ending proofs that nothing takes any more: %w", err)
	}
	return nil
}
