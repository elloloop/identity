package app

import (
	"context"
	"errors"

	"github.com/elloloop/identity/internal/observability"

	"go.opentelemetry.io/otel/attribute"

	"github.com/elloloop/identity/pkg/email"
	"github.com/elloloop/identity/pkg/idv"
	"github.com/elloloop/identity/pkg/oauth"
)

// tracedIDVProvider wraps an idv.Provider with client-kind spans so
// outbound BeginVerification / GetVerification calls show up in a
// distributed trace.
type tracedIDVProvider struct {
	inner idv.Provider
}

// wrapIDVProvider returns p wrapped in client-kind spans. Returns nil
// when p is nil so callers can construct optional providers without
// special-casing.
func wrapIDVProvider(p idv.Provider) idv.Provider {
	if p == nil {
		return nil
	}
	return &tracedIDVProvider{inner: p}
}

func (t *tracedIDVProvider) Name() string { return t.inner.Name() }

func (t *tracedIDVProvider) BeginVerification(ctx context.Context, req idv.Request) (*idv.Session, error) {
	ctx, end := observability.StartClient(
		ctx, "idv.BeginVerification",
		attribute.String("idv.provider", t.inner.Name()),
	)
	s, err := t.inner.BeginVerification(ctx, req)
	end(err)
	return s, err
}

func (t *tracedIDVProvider) GetVerification(ctx context.Context, providerSessionID string) (*idv.StatusResult, error) {
	ctx, end := observability.StartClient(
		ctx, "idv.GetVerification",
		attribute.String("idv.provider", t.inner.Name()),
	)
	r, err := t.inner.GetVerification(ctx, providerSessionID)
	end(err)
	return r, err
}

// tracedExchanger wraps oauth.Exchanger with a client-kind span for
// the outbound token-endpoint POST. When the inner value also
// satisfies oauth.Authorizer (the production Google / Microsoft /
// GitHub implementations do), the wrapper exposes the same surface
// so the service-layer's `exchanger.(oauth.Authorizer)` assertion
// keeps working.
type tracedExchanger struct {
	provider string
	inner    oauth.Exchanger
}

// tracedExchangerWithAuthorizer extends tracedExchanger when the
// inner Exchanger also implements Authorizer. The service layer
// type-asserts on Authorizer to drive BeginOAuthLogin; we preserve
// that by returning this richer type when applicable.
type tracedExchangerWithAuthorizer struct {
	tracedExchanger
	authorizer oauth.Authorizer
}

// wrapOAuthExchanger returns e wrapped in client-kind spans tagged
// with the supplied provider name. When e additionally satisfies
// oauth.Authorizer the returned value does too.
func wrapOAuthExchanger(provider string, e oauth.Exchanger) oauth.Exchanger {
	if e == nil {
		return nil
	}
	base := tracedExchanger{provider: provider, inner: e}
	if a, ok := e.(oauth.Authorizer); ok {
		return &tracedExchangerWithAuthorizer{tracedExchanger: base, authorizer: a}
	}
	return &base
}

func (t *tracedExchanger) Exchange(ctx context.Context, params oauth.ExchangeParams) (*oauth.Identity, error) {
	ctx, end := observability.StartClient(
		ctx, "oauth.Exchange",
		attribute.String("oauth.provider", t.provider),
	)
	id, err := t.inner.Exchange(ctx, params)
	end(err)
	return id, err
}

func (t *tracedExchangerWithAuthorizer) AuthorizationURL(ctx context.Context, redirectURI, state, codeChallenge string) (string, error) {
	ctx, end := observability.StartClient(
		ctx, "oauth.AuthorizationURL",
		attribute.String("oauth.provider", t.provider),
	)
	url, err := t.authorizer.AuthorizationURL(ctx, redirectURI, state, codeChallenge)
	end(err)
	return url, err
}

// tracedMailer wraps an email.Transport with client-kind spans. The
// span is tagged with subject but not the recipient — addresses are
// PII and we already redact them in the existing email logger.
type tracedMailer struct {
	inner email.Transport
}

// wrapMailer returns t wrapped in client-kind spans for Send.
func wrapMailer(t email.Transport) email.Transport {
	if t == nil {
		return nil
	}
	return &tracedMailer{inner: t}
}

func (m *tracedMailer) Send(ctx context.Context, msg email.Message) error {
	ctx, end := observability.StartClient(
		ctx, "email.Send",
		attribute.String("email.subject", msg.Subject),
	)
	err := m.inner.Send(ctx, msg)
	end(addressFreeSendError(err))
	return err
}

// addressFreeSendError is the email package sentinel err wraps, recorded on
// the span in its place: a send error can quote the recipient's address (an
// invalid To, a provider's reply to RCPT TO), and the span must not.
func addressFreeSendError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, email.ErrInvalidMessage):
		return email.ErrInvalidMessage
	default:
		return email.ErrTransport
	}
}
