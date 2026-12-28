package email

import (
	"context"
	"errors"
	"fmt"

	"go.uber.org/zap"
)

// Chain is a Transport that delegates to an ordered list of inner transports,
// trying each in turn until one succeeds. Use it for primary/secondary/tertiary
// failover across providers. Its Send returns nil only when an inner transport
// accepted the message, so a chain of real providers tells the caller whether
// the message left; a LogOnly link would turn every outage into a nil.
type Chain struct {
	logger     *zap.Logger
	transports []Transport

	// OnAttempt, if non-nil, is invoked synchronously after each inner Send
	// with the index of the transport and the error it returned (nil on
	// success). Hook is intended for metrics; keep it cheap and non-blocking.
	OnAttempt func(idx int, err error)
}

// NewChain builds a Chain. Returns an error-on-Send transport if transports is
// empty (rather than panicking) so callers can construct a Chain from config
// without special-casing the zero-provider path.
func NewChain(logger *zap.Logger, transports ...Transport) *Chain {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &Chain{logger: logger, transports: transports}
}

// Send tries each inner transport in order. Returns nil on first success.
// If all fail, returns the last error. It stops at an ErrNoMailbox and returns
// that one: the next provider would be told the same, and every message to a
// mailbox that does not exist lowers our standing with the mailbox's host. Each
// line it logs carries the message's ID and Kind, and never the subject or an
// address that a provider's error repeats.
func (c *Chain) Send(ctx context.Context, m Message) error {
	if err := m.Validate(); err != nil {
		return err
	}
	logger := c.logger.With(sendFields(m)...)
	if len(c.transports) == 0 {
		err := fmt.Errorf("%w: chain has no transports", ErrTransport)
		logger.Error("email_send_failed", zap.Error(err))
		return err
	}

	var lastErr error
	attempts := 0
	for idx, t := range c.transports {
		attempts++
		err := t.Send(ctx, m)
		if c.OnAttempt != nil {
			c.OnAttempt(idx, err)
		}
		if err == nil {
			logger.Info("email_sent", zap.Int("provider_idx", idx))
			return nil
		}
		logger.Warn("email_send_attempt_failed", zap.Int("provider_idx", idx), zap.String("error", RedactText(err.Error())))
		lastErr = err
		if errors.Is(err, ErrNoMailbox) {
			break
		}
	}

	logger.Error("email_send_failed", zap.Int("attempts", attempts), zap.String("error", RedactText(lastErr.Error())))
	return lastErr
}
