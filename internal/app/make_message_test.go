package app

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/message"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/email"
)

// peopleRelays keeps what reaches the relay of the host, and which servers of projects are called. None of those
// answers.
type peopleRelays struct {
	mu     sync.Mutex
	host   []email.Message
	called []string
}

func (r *peopleRelays) Send(_ context.Context, m email.Message) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.host = append(r.host, m)
	return nil
}

func (r *peopleRelays) DialSMTP(_ context.Context, host string, port int, _ *tls.Config) (net.Conn, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.called = append(r.called, net.JoinHostPort(host, strconv.Itoa(port)))
	return nil, errors.New("nobody answers")
}

// given hands the relays to a host.
func (r *peopleRelays) given(deps *Deps) { deps.EmailTransport, deps.SMTPDialer = r, r }

// seen is what reached them so far.
func (r *peopleRelays) seen() (host []email.Message, called []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.host, r.called
}

func TestMakeMessage(t *testing.T) {
	t.Parallel()

	t.Run("made", func(t *testing.T) {
		t.Parallel()
		peopleMade(t, "message", makeMessage)
	})

	t.Run("a key of the relay that is no name stops the start", func(t *testing.T) {
		t.Parallel()
		h, _ := peopleHost(t, store.New(nil), func(deps *Deps) { deps.Config.EmailRelayDKIM = "s1=s1.relay.example" })
		a := peopleBefore(t, h, "message")
		require.ErrorContains(t, makeMessage(h, a), "GATEWAY_EMAIL_RELAY_DKIM: entry 1")
		assert.Nil(t, a.message.Service)
	})

	t.Run("mail that cannot say whose server it goes through stops the start", func(t *testing.T) {
		t.Parallel()
		h, _ := peopleHost(t, store.New(nil))
		a := peopleBefore(t, h, "message")
		h.senders.mailer = struct{ email.Transport }{h.senders.mailer}
		require.EqualError(t, makeMessage(h, a), "what carries the mail cannot say whose server it goes through (Mail)")
		assert.Nil(t, a.message.Service)
	})

	t.Run("the mail of a project goes through the server it goes through", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		relays := &peopleRelays{}
		h, clock := peopleHost(t, db, relays.given)
		a := peopleAreas(t, h)
		_, err := store.NewSenderDomains(db).Save(ctx, identity.SenderDomain{
			ProjectID: identity.ProjectOf(ctx).ID, Domain: "acme.example", State: message.SenderReady,
			Findings: json.RawMessage(`[{"record":"spf","ok":true}]`), CheckedAtMs: clock.Load(), ReadySinceMs: clock.Load(),
		})
		require.NoError(t, err)

		look := identity.Project{Look: identity.ProjectLook{Name: "Acme", SenderAddress: "hello@acme.example"}}
		post := func(delivery service.ProjectEmailDeliveryConfig) error {
			return a.message.Post(peopleIn(ctx, look, service.ProjectScope{EmailDelivery: delivery}),
				identity.Outgoing{Kind: "way_added", ToAddress: "alice@acme.example"},
				identity.Drawn{From: "Acme <hello@acme.example>", Subject: "A passkey was added", Text: "A passkey was added."})
		}

		// Its own server does not answer, and the host's is not asked in its place.
		peopleRefused(t, post(service.ProjectEmailDeliveryConfig{
			Source: service.IntegrationSourceProject,
			SMTP:   service.ProjectSMTPConfig{Host: "mail.acme.example", Port: 587},
		}), connect.CodeUnavailable, refusal.RelayRefused)
		sent, called := relays.seen()
		assert.Empty(t, sent)
		assert.Equal(t, []string{"mail.acme.example:587"}, called)

		require.NoError(t, post(service.ProjectEmailDeliveryConfig{Source: service.IntegrationSourceHostDefault}))
		sent, called = relays.seen()
		assert.Len(t, called, 1)
		require.Len(t, sent, 1)
		assert.Equal(t, "alice@acme.example", sent[0].To)
		assert.Equal(t, "Acme <hello@acme.example>", sent[0].From)
	})

	t.Run("a project in the look of the host sends under the address of the host", func(t *testing.T) {
		t.Parallel()
		h, _ := peopleHost(t, store.New(nil), (&peopleRelays{}).given, func(deps *Deps) {
			deps.Config.ProjectLookJSON = `{"name":"Example","sender_address":"hello@example.com"}`
			deps.Config.SMTPFrom = "relay@example.com"
		})
		a := peopleAreas(t, h)
		ctx := identity.WithProject(t.Context(), identity.Project{ID: "acme-project"})
		for name, shown := range map[string]string{"it shows the host's": "hello@example.com", "it shows none": ""} {
			address, whose, err := a.message.InUse(peopleIn(ctx, identity.Project{Look: identity.ProjectLook{
				Source: service.IntegrationSourceHostDefault, SenderAddress: shown,
			}}, service.ProjectScope{
				EmailDelivery: service.ProjectEmailDeliveryConfig{Source: service.IntegrationSourceHostDefault},
			}))
			require.NoError(t, err, name)
			assert.Equal(t, "hello@example.com", address, name)
			assert.Equal(t, message.FromHost, whose, name)
		}
	})
}

// A host that has an address and no relay has nothing to send under it by, so a project with a server of its own and a
// sender that is not ready sends nothing.
func TestMakeMessageOfAHostWithoutARelay(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	relays := &peopleRelays{}
	h, _ := peopleHost(t, db, func(deps *Deps) {
		deps.EmailTransport, deps.SMTPDialer, deps.Config.SMTPFrom = nil, relays, "relay@example.com"
	})
	a := peopleAreas(t, h)
	acme := peopleIn(ctx, identity.Project{Look: identity.ProjectLook{Name: "Acme", SenderAddress: "hello@acme.example"}},
		service.ProjectScope{EmailDelivery: service.ProjectEmailDeliveryConfig{
			Source: service.IntegrationSourceProject, SMTP: service.ProjectSMTPConfig{Host: "mail.acme.example", Port: 587},
		}})

	_, err := a.message.Now(acme, "sign_in_code", identity.Told{Typed: "alice@acme.example", Language: "en"}, map[string]string{"code": "123456"})
	_, called := relays.seen()
	assert.Empty(t, called, "its own server is not handed the host's address")
	peopleRefused(t, err, connect.CodeFailedPrecondition, refusal.MailNotSetUp)
	sends, err := a.message.Sends(acme)
	require.NoError(t, err)
	assert.False(t, sends)
}

func TestRelayOf(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		look, from, spf, keys string
		want                  message.Relay
	}{
		"nothing is set": {},
		"an address for the relay alone": {
			from: "relay@example.com", want: message.Relay{From: "relay@example.com"},
		},
		"an address with a name before it": {
			from: "Acme <relay@example.com>", want: message.Relay{From: "relay@example.com"},
		},
		"the look names one too": {
			look: `{"sender_address":"hello@example.com"}`, from: "relay@example.com",
			want: message.Relay{From: "hello@example.com"},
		},
		"what a domain must have": {
			spf: "spf.relay.example", keys: "s1._domainkey=s1.relay.example, s2._domainkey=s2.relay.example",
			want: message.Relay{Include: "spf.relay.example", Keys: []message.RelayKey{
				{Name: "s1._domainkey", Target: "s1.relay.example"}, {Name: "s2._domainkey", Target: "s2.relay.example"},
			}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h, _ := peopleHost(t, store.New(nil), func(deps *Deps) {
				deps.Config.ProjectLookJSON, deps.Config.SMTPFrom = tc.look, tc.from
				deps.Config.EmailRelaySPF, deps.Config.EmailRelayDKIM = tc.spf, tc.keys
			})
			got, err := relayOf(h)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestBareAddress(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ from, want string }{
		"nothing":        {},
		"alone":          {"hello@acme.example", "hello@acme.example"},
		"after a name":   {`"Acme, Inc." <hello@acme.example>`, "hello@acme.example"},
		"in its angles":  {"<hello@acme.example>", "hello@acme.example"},
		"on one machine": {"dev@localhost", "dev@localhost"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := bareAddress(tc.from)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	t.Run("one that is none stops the start, and is not repeated", func(t *testing.T) {
		t.Parallel()
		h, _ := peopleHost(t, store.New(nil), func(deps *Deps) { deps.Config.SMTPFrom = "alice at acme.example" })
		a := peopleBefore(t, h, "message")
		require.EqualError(t, makeMessage(h, a), "GATEWAY_SMTP_FROM: it is not an address")
		assert.Nil(t, a.message.Service)
	})
}
