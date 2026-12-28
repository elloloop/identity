package ways

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/netguard"
	"github.com/elloloop/identity/pkg/oauth"
)

// What went wrong at a provider, as far as an answer has to tell it apart.
type providerTrouble int

const (
	// answerRefused is an answer that does not hold: a code the provider does not know, or a token that is not for us.
	answerRefused providerTrouble = iota
	// callerGone is a request whose caller went away.
	callerGone
	// notReached is a provider that gave no answer, or an answer of its own trouble.
	notReached
	// setUpWrong is a client the provider does not take, or an address of a provider that cannot be one. Only whoever
	// set the project up can mend it.
	setUpWrong
)

// providerFault turns an error of a provider's client into what the caller is told. What the provider said, and which
// host was asked, is in the log only: a project may name its own provider, and the caller may be anybody. The client
// promises that no code, token or address is in its errors.
func (s *Service) providerFault(ctx context.Context, p string, err error) error {
	log := observability.LoggerFor(ctx, s.Log).With(
		refusal.ProjectID(identity.ProjectOf(ctx).ID), refusal.Provider(p), zap.Error(err))
	switch troubleOf(err) {
	case callerGone:
		return fmt.Errorf("asking the sign-in provider: %w", context.Canceled)
	case notReached:
		log.Warn("provider_unreachable")
		return identity.Refuse(connect.CodeUnavailable, refusal.ProviderUnreachable,
			"The sign-in provider could not be reached. Try again.")
	case setUpWrong:
		log.Error("provider_set_up_wrong") // Somebody of the project has to act.
		return identity.Refuse(connect.CodeUnavailable, refusal.ProviderSetUpWrong, "This provider cannot be used just now.")
	default:
		log.Info("provider_answer_refused")
		return refuse(refusal.ProviderAnswerInvalid)
	}
}

// troubleOf sorts an error of a provider's client. An address inside our own network says no more than one that is
// down.
func troubleOf(err error) providerTrouble {
	var asked *url.Error
	var network net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return callerGone
	case errors.As(err, &asked) && asked.Op == "parse", errors.Is(err, oauth.ErrClientRefused):
		return setUpWrong
	case errors.Is(err, netguard.ErrBlocked), errors.Is(err, oauth.ErrUnreachable), errors.As(err, &asked), errors.As(err, &network):
		return notReached
	}
	return answerRefused
}
