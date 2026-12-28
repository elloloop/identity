package observability

import (
	"context"
	"errors"
	"net/http"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel/attribute"

	"github.com/elloloop/identity/pkg/email"
	"github.com/elloloop/identity/pkg/events"
	"github.com/elloloop/identity/pkg/idv"
	"github.com/elloloop/identity/pkg/oauth"
	"github.com/elloloop/identity/pkg/sms"
	"github.com/elloloop/identity/pkg/templatemsg"
)

// TracedIDVProvider wraps an idv.Provider with client-kind spans so
// outbound BeginVerification / GetVerification calls show up in a
// distributed trace.
type TracedIDVProvider struct {
	inner idv.Provider
}

// WrapIDVProvider returns p wrapped in client-kind spans. Returns nil
// when p is nil so callers can construct optional providers without
// special-casing.
func WrapIDVProvider(p idv.Provider) idv.Provider {
	if p == nil {
		return nil
	}
	return &TracedIDVProvider{inner: p}
}

func (t *TracedIDVProvider) Name() string { return t.inner.Name() }

func (t *TracedIDVProvider) BeginVerification(ctx context.Context, req idv.Request) (*idv.Session, error) {
	ctx, end := StartClient(
		ctx, "idv.BeginVerification",
		attribute.String("idv.provider", t.inner.Name()),
	)
	s, err := t.inner.BeginVerification(ctx, req)
	end(err)
	return s, err
}

func (t *TracedIDVProvider) GetVerification(ctx context.Context, providerSessionID string) (*idv.StatusResult, error) {
	ctx, end := StartClient(
		ctx, "idv.GetVerification",
		attribute.String("idv.provider", t.inner.Name()),
	)
	r, err := t.inner.GetVerification(ctx, providerSessionID)
	end(err)
	return r, err
}

// TracedExchanger wraps oauth.Exchanger with a client-kind span for
// the outbound token-endpoint POST. When the inner value also
// satisfies oauth.Authorizer (the production Google / Microsoft /
// GitHub implementations do), the wrapper exposes the same surface
// so the service-layer's `exchanger.(oauth.Authorizer)` assertion
// keeps working.
type TracedExchanger struct {
	provider string
	inner    oauth.Exchanger
}

// tracedExchangerWithAuthorizer extends TracedExchanger when the
// inner Exchanger also implements Authorizer. The service layer
// type-asserts on Authorizer to drive BeginOAuthLogin; we preserve
// that by returning this richer type when applicable.
type tracedExchangerWithAuthorizer struct {
	TracedExchanger
	authorizer oauth.Authorizer
}

// WrapOAuthExchanger returns e wrapped in client-kind spans tagged
// with the supplied provider name. When e additionally satisfies
// oauth.Authorizer the returned value does too.
func WrapOAuthExchanger(provider string, e oauth.Exchanger) oauth.Exchanger {
	if e == nil {
		return nil
	}
	base := TracedExchanger{provider: provider, inner: e}
	if a, ok := e.(oauth.Authorizer); ok {
		return &tracedExchangerWithAuthorizer{TracedExchanger: base, authorizer: a}
	}
	return &base
}

func (t *TracedExchanger) Exchange(ctx context.Context, params oauth.ExchangeParams) (*oauth.Identity, error) {
	ctx, end := StartClient(
		ctx, "oauth.Exchange",
		attribute.String("oauth.provider", t.provider),
	)
	id, err := t.inner.Exchange(ctx, params)
	end(err)
	return id, err
}

func (t *tracedExchangerWithAuthorizer) AuthorizationURL(ctx context.Context, redirectURI, state, codeChallenge string) (string, error) {
	ctx, end := StartClient(
		ctx, "oauth.AuthorizationURL",
		attribute.String("oauth.provider", t.provider),
	)
	url, err := t.authorizer.AuthorizationURL(ctx, redirectURI, state, codeChallenge)
	end(err)
	return url, err
}

// TracedMailer wraps an email.Transport with client-kind spans. The span is
// tagged with the message's ID and kind where it has them. It has neither the
// recipient, whose address is personal data, nor the subject, which may hold a
// sign-in code.
type TracedMailer struct {
	inner email.Transport
}

// WrapMailer returns t wrapped in client-kind spans for Send.
func WrapMailer(t email.Transport) email.Transport {
	if t == nil {
		return nil
	}
	return &TracedMailer{inner: t}
}

func (m *TracedMailer) Send(ctx context.Context, msg email.Message) error {
	var attrs []attribute.KeyValue
	if msg.ID != "" {
		attrs = append(attrs, attribute.String("email.message_id", msg.ID))
	}
	if msg.Kind != "" {
		attrs = append(attrs, attribute.String("email.kind", msg.Kind))
	}
	ctx, end := StartClient(ctx, "email.Send", attrs...)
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

// WrapSMSSender wraps an sms.Sender with client-kind spans carrying only the
// provider name (never phone numbers or OTP codes).
func WrapSMSSender(provider string, s sms.Sender) sms.Sender {
	if s == nil {
		return nil
	}
	return &tracedSMSSender{provider: provider, inner: s}
}

type tracedSMSSender struct {
	provider string
	inner    sms.Sender
}

func (t *tracedSMSSender) Send(ctx context.Context, m sms.Message) error {
	ctx, end := StartClient(ctx, "sms.Send", attribute.String("sms.provider", t.provider))
	err := t.inner.Send(ctx, m)
	end(phoneFreeSMSError(err))
	return err
}

func phoneFreeSMSError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, sms.ErrInvalidMessage):
		return sms.ErrInvalidMessage
	case errors.Is(err, sms.ErrProviderUnavailable):
		return sms.ErrProviderUnavailable
	default:
		return sms.ErrTransport
	}
}

// WrapTemplateMessageSender wraps a templatemsg.Sender with client-kind spans
// carrying only the provider name (never recipient numbers or verification codes).
func WrapTemplateMessageSender(provider string, s templatemsg.Sender) templatemsg.Sender {
	if s == nil {
		return nil
	}
	return &tracedTemplateSender{provider: provider, inner: s}
}

type tracedTemplateSender struct {
	provider string
	inner    templatemsg.Sender
}

func (t *tracedTemplateSender) Send(ctx context.Context, m templatemsg.Message) error {
	ctx, end := StartClient(ctx, "templatemsg.Send", attribute.String("templatemsg.provider", t.provider))
	err := t.inner.Send(ctx, m)
	end(addressFreeTemplateError(err))
	return err
}

func addressFreeTemplateError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, templatemsg.ErrInvalidMessage):
		return templatemsg.ErrInvalidMessage
	default:
		return templatemsg.ErrTransport
	}
}

// WrapEventSender wraps an events.Sender with client-kind webhook delivery spans
// tagged only with non-PII event/delivery identifiers.
func WrapEventSender(s events.Sender) events.Sender {
	if s == nil {
		return nil
	}
	return &tracedEventSender{inner: s}
}

type tracedEventSender struct {
	inner events.Sender
}

func (t *tracedEventSender) Deliver(ctx context.Context, d *events.Delivery, sub events.Subscription) error {
	var attrs []attribute.KeyValue
	if d != nil && d.EventID != "" {
		attrs = append(attrs, attribute.String("event.id", d.EventID))
	}
	ctx, end := StartClient(ctx, "webhooks.Deliver", attrs...)
	err := t.inner.Deliver(ctx, d, sub)
	end(err)
	return err
}

// WrapHTTPClient instruments client's Transport with otelhttp so outbound HTTP
// requests record OpenTelemetry client spans without changing timeouts or dialers.
func WrapHTTPClient(client *http.Client) *http.Client {
	if client == nil {
		return nil
	}
	base := client.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	if _, already := base.(*otelhttp.Transport); already {
		return client
	}
	cloned := *client
	cloned.Transport = otelhttp.NewTransport(base)
	return &cloned
}
