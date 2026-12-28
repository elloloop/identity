package observability

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/elloloop/identity/pkg/email"
	"github.com/elloloop/identity/pkg/idv"
	"github.com/elloloop/identity/pkg/oauth"
)

// fakeIDV is a minimal idv.Provider used to assert WrapIDVProvider
// passes through both Name() and the two methods plus surfaces errors.
type fakeIDV struct {
	begin func(context.Context, idv.Request) (*idv.Session, error)
	get   func(context.Context, string) (*idv.StatusResult, error)
}

func (f *fakeIDV) Name() string { return "fake" }
func (f *fakeIDV) BeginVerification(ctx context.Context, r idv.Request) (*idv.Session, error) {
	return f.begin(ctx, r)
}

func (f *fakeIDV) GetVerification(ctx context.Context, id string) (*idv.StatusResult, error) {
	return f.get(ctx, id)
}

func TestWrapIDVProvider_PassesThrough(t *testing.T) {
	t.Parallel()

	if got := WrapIDVProvider(nil); got != nil {
		t.Errorf("WrapIDVProvider(nil) = %v, want nil", got)
	}

	want := &idv.Session{ProviderSessionID: "sess"}
	errBoom := errors.New("boom")
	wrapped := WrapIDVProvider(&fakeIDV{
		begin: func(_ context.Context, r idv.Request) (*idv.Session, error) {
			if r.UserID != "u" {
				t.Errorf("begin: r.UserID = %q, want u", r.UserID)
			}
			return want, nil
		},
		get: func(_ context.Context, id string) (*idv.StatusResult, error) {
			if id != "s" {
				t.Errorf("get: id = %q, want s", id)
			}
			return nil, errBoom
		},
	})
	if wrapped.Name() != "fake" {
		t.Errorf("Name() = %q, want fake", wrapped.Name())
	}
	got, err := wrapped.BeginVerification(context.Background(), idv.Request{UserID: "u"})
	if err != nil || got != want {
		t.Errorf("BeginVerification: %v %v", got, err)
	}
	if _, err := wrapped.GetVerification(context.Background(), "s"); !errors.Is(err, errBoom) {
		t.Errorf("GetVerification err = %v, want %v", err, errBoom)
	}
}

// fakeExchanger implements oauth.Exchanger only. Asserts the
// non-Authorizer branch of WrapOAuthExchanger.
type fakeExchanger struct {
	id *oauth.Identity
}

func (f *fakeExchanger) Exchange(_ context.Context, _ oauth.ExchangeParams) (*oauth.Identity, error) {
	return f.id, nil
}

// fakeExchAuth implements both Exchanger and Authorizer to drive the
// type-asserting branch the service layer depends on.
type fakeExchAuth struct {
	*fakeExchanger
	url string
}

func (f *fakeExchAuth) AuthorizationURL(context.Context, string, string, string) (string, error) {
	return f.url, nil
}

func TestWrapOAuthExchanger(t *testing.T) {
	t.Parallel()

	if got := WrapOAuthExchanger("p", nil); got != nil {
		t.Errorf("WrapOAuthExchanger(nil) = %v, want nil", got)
	}

	plain := &fakeExchanger{id: &oauth.Identity{Email: "x@y"}}
	wrapped := WrapOAuthExchanger("google", plain)
	if _, ok := wrapped.(oauth.Authorizer); ok {
		t.Errorf("plain exchanger wrapper should not satisfy Authorizer")
	}
	id, err := wrapped.Exchange(context.Background(), oauth.ExchangeParams{Code: "code", RedirectURI: "https://r"})
	if err != nil || id.Email != "x@y" {
		t.Errorf("Exchange: %v %v", id, err)
	}

	full := &fakeExchAuth{fakeExchanger: &fakeExchanger{id: &oauth.Identity{Email: "z"}}, url: "https://auth"}
	wrapped2 := WrapOAuthExchanger("google", full)
	a, ok := wrapped2.(oauth.Authorizer)
	if !ok {
		t.Fatalf("full exchanger wrapper should satisfy Authorizer")
	}
	url, err := a.AuthorizationURL(context.Background(), "r", "s", "c")
	if err != nil || url != "https://auth" {
		t.Errorf("AuthorizationURL: %v %v", url, err)
	}
}

type fakeMailer struct {
	last email.Message
	err  error
}

func (f *fakeMailer) Send(_ context.Context, m email.Message) error {
	f.last = m
	return f.err
}

func TestWrapMailer(t *testing.T) {
	t.Parallel()

	if got := WrapMailer(nil); got != nil {
		t.Errorf("WrapMailer(nil) = %v, want nil", got)
	}

	f := &fakeMailer{}
	wrapped := WrapMailer(f)
	msg := email.Message{To: "user@example.com", Subject: "subj", Text: "b"}
	if err := wrapped.Send(context.Background(), msg); err != nil {
		t.Errorf("Send: %v", err)
	}
	if f.last.Subject != "subj" {
		t.Errorf("inner Send not invoked correctly: %+v", f.last)
	}
}

// A send error can quote the recipient's address; the span records the
// email package's address-free sentinel instead, while the caller still
// gets the full error.
func TestWrapMailer_SpanErrorCarriesNoAddress(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithSyncer(exporter),
		sdktrace.WithSampler(sdktrace.AlwaysSample()),
	)
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
	prevTP := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	t.Cleanup(func() { otel.SetTracerProvider(prevTP) })

	const address = "invitee@example.com"
	for name, tc := range map[string]struct {
		err  error
		want error
	}{
		"provider refusal": {fmt.Errorf("%w: RCPT TO: 550 no such user %s", email.ErrTransport, address), email.ErrTransport},
		"invalid message":  {fmt.Errorf("%w: invalid to address %q", email.ErrInvalidMessage, address), email.ErrInvalidMessage},
		"unwrapped error":  {fmt.Errorf("dial failed for %s", address), email.ErrTransport},
	} {
		t.Run(name, func(t *testing.T) {
			exporter.Reset()
			err := WrapMailer(&fakeMailer{err: tc.err}).Send(context.Background(), email.Message{To: address, Subject: "s", Text: "t"})
			if !errors.Is(err, tc.err) {
				t.Fatalf("Send = %v, want the inner error", err)
			}
			spans := exporter.GetSpans()
			if len(spans) != 1 {
				t.Fatalf("want 1 span, got %d", len(spans))
			}
			s := spans[0]
			if s.Status.Description != tc.want.Error() {
				t.Errorf("status = %q, want %q", s.Status.Description, tc.want.Error())
			}
			for _, ev := range s.Events {
				for _, attr := range ev.Attributes {
					if strings.Contains(attr.Value.String(), address) {
						t.Errorf("span event %q attribute %s carries the address", ev.Name, attr.Key)
					}
				}
			}
		})
	}
}

// A project may put the code into the subject, so the span has the message's
// ID and kind instead.
func TestTracedMailerSpanHasNoSubject(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithSyncer(exporter),
		sdktrace.WithSampler(sdktrace.AlwaysSample()),
	)
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
	prevTP := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	t.Cleanup(func() { otel.SetTracerProvider(prevTP) })

	const code = "731904"
	named := map[string]string{"email.message_id": "message-1", "email.kind": "sign_in_code"}
	for name, tc := range map[string]struct {
		id, kind string
		err      error
		want     map[string]string
	}{
		"sent":                         {"message-1", "sign_in_code", nil, named},
		"failed":                       {"message-1", "sign_in_code", email.ErrTransport, named},
		"a message without the two":    {"", "", nil, map[string]string{}},
		"a message with only its kind": {"", "sign_in_code", nil, map[string]string{"email.kind": "sign_in_code"}},
	} {
		t.Run(name, func(t *testing.T) {
			exporter.Reset()
			err := WrapMailer(&fakeMailer{err: tc.err}).Send(context.Background(), email.Message{
				To: "alice@acme.example", Subject: code + " is your code", Text: "t", ID: tc.id, Kind: tc.kind,
			})
			require.ErrorIs(t, err, tc.err)

			spans := exporter.GetSpans()
			require.Len(t, spans, 1)
			got := map[string]string{}
			for _, attr := range spans[0].Attributes {
				got[string(attr.Key)] = attr.Value.String()
			}
			assert.Equal(t, tc.want, got)
			assert.NotContains(t, fmt.Sprint(got), code)
			if tc.err == nil {
				assert.Empty(t, spans[0].Events)
				return
			}
			assert.Equal(t, tc.err.Error(), spans[0].Status.Description)
			assert.NotEmpty(t, spans[0].Events, "an error is still recorded")
		})
	}
}
