package email

import (
	"context"

	"go.uber.org/zap"
)

type logOnlyTransport struct {
	logger *zap.Logger
}

// NewLogOnly returns a Transport that logs each Send at WARN and returns nil.
// It is the transport when no SMTP server is configured, so a nil error from
// it means nothing was sent. The line records that a message was dropped,
// with its ID and Kind, never
// its subject or body (sign-in codes, magic links and reset links are bearer
// credentials) or the full address.
func NewLogOnly(logger *zap.Logger) Transport {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &logOnlyTransport{logger: logger}
}

func (l *logOnlyTransport) Send(_ context.Context, m Message) error {
	if err := m.Validate(); err != nil {
		return err
	}
	l.logger.With(sendFields(m)...).Warn(
		"email_disabled_no_transport",
		zap.Int("text_bytes", len(m.Text)),
		zap.Int("html_bytes", len(m.HTML)),
	)
	return nil
}
