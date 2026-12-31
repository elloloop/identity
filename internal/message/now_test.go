package message

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/email"
)

const (
	tellingCode   = "482913"
	tellingPhone  = "+1 555 0142"
	tellingSender = "hello@acme.example" // an address of the project's own
)

// tellingRefused asserts that a call was refused with a reason, and returns the refusal.
func tellingRefused(t *testing.T, err error, reason refusal.Reason) *identity.Refusal {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, reason, refused.Reason)
	return refused
}

// tellingUntil asserts that a call was refused as mail does not reach the address, and until when.
func tellingUntil(t *testing.T, err error, untilMs int64) {
	t.Helper()
	refused := tellingRefused(t, err, refusal.AddressUnreachable)
	assert.Equal(t, connect.CodeFailedPrecondition, refused.Code)
	details, is := refused.Detail.(*identitypb.AddressUnreachableDetails)
	require.True(t, is, "the refusal says when to try again")
	assert.Equal(t, untilMs, details.GetTryAgainAt().AsTime().UnixMilli())
}

// tellingOwnSender gives a project an address of its own to send under, and nothing of the host's look.
func tellingOwnSender(p *identity.Project) {
	p.Look.Source, p.Look.SenderAddress, p.Look.SenderName = "own", tellingSender, "Acme"
}

// tellingNoSender gives a project a look of its own that names no address, so it has none to send under.
func tellingNoSender(p *identity.Project) {
	tellingOwnSender(p)
	p.Look.SenderAddress = ""
}

// sender keeps what a check of the domain of tellingSender found.
func (w *tellingWorld) sender(ctx context.Context, state string) {
	w.t.Helper()
	_, err := w.Senders.Save(ctx, identity.SenderDomain{
		ProjectID: identity.ProjectOf(ctx).ID, Domain: "acme.example", State: state, Findings: sendersFound, CheckedAtMs: w.now(),
	})
	require.NoError(w.t, err)
}

// reported keeps that mail to an address came back, or was not wanted, just now.
func (w *tellingWorld) reported(ctx context.Context, address, reason string) {
	w.t.Helper()
	_, err := w.Undeliverable.Mark(ctx, identity.Undeliverable{
		ProjectID: identity.ProjectOf(ctx).ID, ToDigest: messageDigest(w.Key, identity.ProjectOf(ctx).ID, address),
		Domain: domainOf(address), Reason: reason, UpdatedAtMs: w.now(),
	})
	require.NoError(w.t, err)
}

// known is what is kept against an address, and nil for nothing.
func (w *tellingWorld) known(ctx context.Context, address string) *identity.Undeliverable {
	w.t.Helper()
	_, bad, err := w.knownAgainst(ctx, address)
	require.NoError(w.t, err)
	return bad
}

// messagesCounted is what became of the messages of the project of ctx, as "kind result whose".
func (w *tellingWorld) messagesCounted(ctx context.Context) map[string]int64 {
	w.t.Helper()
	counted := map[string]int64{}
	for labels, n := range w.counted("identity_messages_total") {
		values := map[string]string{}
		for label := range strings.SplitSeq(labels, ",") {
			name, value, _ := strings.Cut(label, "=")
			values[name] = value
		}
		if values["project"] == identity.ProjectOf(ctx).ID {
			counted[values["kind"]+" "+values["result"]+" "+values["whose"]] = n
		}
	}
	return counted
}

func TestReady(t *testing.T) {
	t.Parallel()
	noMail, noText := refusal.MailNotSetUp, refusal.TextNotSetUp
	for name, c := range map[string]struct {
		kind   string
		look   func(*identity.Project)
		route  string
		state  string // of the project's own domain, where it was looked up
		phones tellingPhones
		want   refusal.Reason
	}{
		"a mail under the project's own address": {kind: "sign_in_code", look: tellingOwnSender, route: FromProject, state: SenderReady},
		"its own address, which is not ready":    {kind: "sign_in_code", look: tellingOwnSender, route: FromProject, state: SenderNotReady},
		"its own address, which nobody looked up": {
			kind: "sign_in_code", look: tellingOwnSender, route: FromProject,
		},
		"the host's address, which the project chose": {kind: "sign_in_code", route: FromHost},
		"the host's address, until its own is ready": {
			kind: "sign_in_code", look: func(p *identity.Project) { p.Look.SenderAddress = tellingSender }, route: FromHost, state: SenderNotReady,
		},
		"the host's relay, and nothing to send under": {
			kind: "sign_in_code", look: func(p *identity.Project) { p.Look.Source = "own" }, route: FromHost, want: noMail,
		},
		"no relay": {kind: "sign_in_code", route: FromNone, want: noMail},
		"a link":   {kind: "invitation", route: FromHost},
		"no page for a link": {
			kind: "invitation", look: func(p *identity.Project) { p.Look.LinkBase = "" }, route: FromHost, want: refusal.LinkBaseMissing,
		},
		"no page, and no link in it": {kind: "sign_in_code", look: func(p *identity.Project) { p.Look.LinkBase = "" }, route: FromHost},
		"no name": {
			kind: "sign_in_code", look: func(p *identity.Project) { p.Look.Name = "" }, route: FromHost, want: refusal.LookNameMissing,
		},
		"a text": {kind: "sign_in_code_text", route: FromNone, phones: tellingPhones{channels: []string{bySMS}, whose: FromHost}},
		"a text without a channel": {
			kind: "sign_in_code_text", route: FromHost, phones: tellingPhones{whose: FromHost}, want: noText,
		},
		"a text with a channel and no account": {
			kind: "sign_in_code_text", route: FromHost, phones: tellingPhones{channels: []string{bySMS}, whose: FromNone}, want: noText,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newTellingWorld(t)
			ctx = tellingLook(ctx, c.look)
			w.relay.route, w.phones = c.route, &c.phones
			w.Phones = w.phones
			if c.state != "" {
				w.sender(ctx, c.state)
			}
			err := w.Ready(ctx, c.kind)
			if c.want == "" {
				require.NoError(t, err)
				return
			}
			assert.Equal(t, connect.CodeFailedPrecondition, tellingRefused(t, err, c.want).Code)
		})
	}
	t.Run("a kind that is not listed is an error", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		require.ErrorContains(t, w.Ready(ctx, "sign_in_word"), "sign_in_word")
	})
	t.Run("the settings cannot be read", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		w.relay.broken, w.phones.broken = errTelling, errTelling
		require.ErrorIs(t, w.Ready(ctx, "sign_in_code"), errTelling)
		require.ErrorIs(t, w.Ready(ctx, "sign_in_code_text"), errTelling)
	})
}

func TestNow(t *testing.T) {
	t.Parallel()
	secret := map[string]string{"code": tellingCode}

	t.Run("a code arrives", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		_, alice, _ := w.acme(ctx)
		w.words.languages = map[string]string{alice: "fr"}
		ctx = identity.WithCaller(ctx, identity.Caller{UserAgent: "Browser"})
		m, err := w.Now(ctx, "sign_in_code", identity.Told{Typed: tellingAliceHome, UserID: alice, Language: "de"}, secret)
		require.NoError(t, err)

		took := w.relay.took()
		require.Len(t, took, 1)
		assert.Equal(t, tellingAliceHome, took[0].To)
		assert.Equal(t, "Acme <"+tellingHost+">", took[0].From)
		assert.Equal(t, "sign_in_code", took[0].Kind)
		assert.Equal(t, "fr", took[0].Language, "in the language of the account, and not of the app that asked")
		assert.Contains(t, took[0].Text, "code="+tellingCode)
		assert.Contains(t, took[0].Text, "asked_from=Browser")
		assert.Contains(t, took[0].Text, "asked_at=31536000000")
		assert.NotContains(t, took[0].Text, "Alice", "whoever reads that address may not be who has the account")

		rows := w.messages(ctx)
		require.Len(t, rows, 1)
		assert.Equal(t, took[0].ID, rows[0].ID, "a report of the relay finds the row by the id")
		assert.Empty(t, rows[0].ToAddress)
		assert.Equal(t, messageDigest(w.Key, identity.ProjectOf(ctx).ID, tellingAliceHome), rows[0].ToDigest)
		assert.Equal(t, "mail.example", rows[0].ToDomain)
		assert.Equal(t, alice, rows[0].UserID)
		assert.Equal(t, "fr", rows[0].Language)
		assert.Equal(t, "Acme <"+tellingHost+">", rows[0].SentFrom)
		assert.Equal(t, tellingStart, rows[0].SentAtMs)
		assert.Empty(t, tellingFields(t, rows[0]), "what its words said goes with the address")
		assert.Equal(t, rows[0], m, "what is returned is the row")
		assert.Equal(t, map[string]int64{"sign_in_code sent host": 1}, w.messagesCounted(ctx))
	})
	t.Run("an invitation names the company, and the link is in no row", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		acme, _, _ := w.acme(ctx)
		about := identity.Told{Typed: "carol@example.com", TenantID: acme, Fields: map[string]string{"inviter_address": tellingAliceAcme}}
		_, err := w.Now(ctx, "invitation", about, map[string]string{"link": "a-token", "report_link": "another-token"})
		require.NoError(t, err)
		require.Len(t, w.relay.took(), 1)
		assert.Contains(t, w.relay.took()[0].Text, "tenant=Acme")
		assert.Contains(t, w.relay.took()[0].Text, "link=a-token")
		rows := w.messages(ctx)
		require.Len(t, rows, 1)
		assert.Empty(t, tellingFields(t, rows[0]), "nor is the address of whoever invited")
		assert.Equal(t, map[string]string{"inviter_address": tellingAliceAcme}, about.Fields, "what the caller gave is not changed")
	})
	t.Run("which browser asked is said only where the reader may have asked", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		acme, alice, bob := w.acme(ctx)
		link := map[string]string{"link": "a-token"}
		invited := identity.Told{Typed: "carol@example.com", TenantID: acme, Fields: map[string]string{"inviter_address": tellingBobAcme}}
		reset := identity.Told{Typed: tellingAliceHome, UserID: alice}
		for name, c := range map[string]struct {
			kind   string
			about  identity.Told
			secret map[string]string
			by     identity.Caller
			said   bool
		}{
			"a code, by somebody signed in":        {"merge_code", identity.Told{Typed: tellingAliceHome, Fields: map[string]string{"account": tellingBobAcme}}, secret, identity.Caller{UserID: bob}, true},
			"a link to reset, by nobody known":     {"reset_password", reset, link, identity.Caller{}, true},
			"a link to reset, by whoever reads it": {"reset_password", reset, link, identity.Caller{UserID: alice}, true},
			"a link to reset, by an admin":         {"reset_password", reset, link, identity.Caller{UserID: bob}, false},
			"a link to reset, by a credential":     {"reset_password", reset, link, identity.Caller{Credential: "nightly"}, false},
			"an invitation, by an admin": {
				"invitation", invited, map[string]string{"link": "a-token", "report_link": "a-token"}, identity.Caller{UserID: bob}, false,
			},
			"an invitation to look after a child, by who does": {
				"guardian_invitation",
				identity.Told{Typed: "carol@example.com", Fields: map[string]string{"inviter": "Bob", "child": "Robin"}},
				link,
				identity.Caller{UserID: bob},
				false,
			},
			"an address that is kept for nobody, by nobody known": {
				"address_kept", identity.Told{Typed: "support@acme.example", TenantID: acme}, nil, identity.Caller{}, true,
			},
			"an invitation, by a credential": {
				"invitation", invited, map[string]string{"link": "a-token", "report_link": "a-token"}, identity.Caller{Credential: "nightly"}, false,
			},
		} {
			c.by.UserAgent = "Browser"
			_, err := w.Now(identity.WithCaller(ctx, c.by), c.kind, c.about, c.secret)
			require.NoError(t, err, name)
			took := w.relay.took()
			assert.Equal(t, c.said, strings.Contains(took[len(took)-1].Text, "asked_from=Browser"), name)
		}
	})
	t.Run("asked for twice, two arrive", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		about := identity.Told{EventID: "event", Typed: tellingAliceHome}
		for range 2 {
			_, err := w.Now(ctx, "sign_in_code", about, secret)
			require.NoError(t, err)
		}
		assert.Len(t, w.relay.took(), 2)
		assert.Len(t, w.messages(ctx), 2)
	})
	t.Run("an address that mail came back from", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		w.reported(ctx, tellingAliceHome, Bounced)
		_, err := w.Now(ctx, "sign_in_code", identity.Told{Typed: tellingAliceHome}, secret)
		tellingUntil(t, err, tellingStart+tellingDay)
		assert.Zero(t, w.relay.tries())
		assert.Empty(t, w.messages(ctx))

		w.clock.Add(tellingDay)
		_, err = w.Now(ctx, "sign_in_code", identity.Told{Typed: tellingAliceHome}, secret)
		require.NoError(t, err, "a day later it is tried again")
	})
	t.Run("one whose reader marked mail as unwanted still gets a code", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		w.reported(ctx, tellingAliceHome, Complained)
		_, err := w.Now(ctx, "sign_in_code", identity.Told{Typed: tellingAliceHome}, secret)
		require.NoError(t, err)
		assert.Len(t, w.relay.took(), 1)
	})
	t.Run("the relay refuses", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		w.relay.refuses(errors.New("451 not now: " + tellingAliceHome + " " + tellingCode))
		_, err := w.Now(ctx, "sign_in_code", identity.Told{Typed: tellingAliceHome}, secret)
		refused := tellingRefused(t, err, refusal.RelayRefused)
		assert.Equal(t, connect.CodeUnavailable, refused.Code)
		assert.NotContains(t, refused.Say, "451")
		assert.Empty(t, w.messages(ctx))
		assert.Nil(t, w.known(ctx, tellingAliceHome), "it says nothing of the address")
		assert.Equal(t, 1, w.relay.tries(), "whoever waits asks again, and nobody for them")
		lines := tellingLines(w.lines)
		assert.Contains(t, lines, "451 not now")
		assert.NotContains(t, lines, tellingCode)
		assert.NotContains(t, lines, tellingAliceHome)
	})
	t.Run("the relay hangs", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			relay := &tellingRelay{answer: func(ctx context.Context, _ email.Message) error {
				<-ctx.Done()
				return ctx.Err()
			}}
			began := time.Now()
			err := New(Deps{Mail: relay}).reach(t.Context(), identity.Outgoing{Channel: byMail}, identity.Drawn{}, tellingCode)
			require.ErrorIs(t, err, context.DeadlineExceeded)
			assert.Equal(t, reachFor, time.Since(began), "the call ends by itself")
		})
	})
	t.Run("there is no such mailbox", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		_, alice, _ := w.acme(ctx)
		w.relay.refuses(errors.Join(email.ErrNoMailbox, errors.New("550 5.1.1 "+tellingAliceHome)))
		_, err := w.Now(ctx, "sign_in_code", identity.Told{Typed: tellingAliceHome, UserID: alice}, secret)
		tellingUntil(t, err, tellingStart+tellingDay)
		assert.Empty(t, w.messages(ctx))
		bad := w.known(ctx, tellingAliceHome)
		require.NotNil(t, bad)
		assert.Equal(t, Bounced, bad.Reason)
		assert.NotContains(t, bad.Detail, "@")

		_, err = w.Now(ctx, "sign_in_code", identity.Told{Typed: tellingAliceHome}, secret)
		tellingUntil(t, err, tellingStart+tellingDay)
		assert.Equal(t, 1, w.relay.tries(), "the relay is not asked again")
	})
	t.Run("a text goes by the first channel that takes it", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		w.phones.channels, w.phones.whose = []string{byApp, bySMS}, FromProject
		w.phones.refuse = map[string]error{byApp: errTelling}
		_, err := w.Now(ctx, "sign_in_code_text", identity.Told{Typed: tellingPhone}, secret)
		require.NoError(t, err)
		assert.Equal(t, []string{
			byApp + ": " + tellingPhone + "|en|" + tellingCode, bySMS + ": " + tellingPhone + "|Acme|code=" + tellingCode,
		}, w.phones.asked)
		assert.Zero(t, w.relay.tries())
		rows := w.messages(ctx)
		require.Len(t, rows, 1)
		assert.Equal(t, byText, rows[0].Channel)
		assert.Equal(t, "Acme", rows[0].SentFrom)
		assert.Empty(t, rows[0].ToAddress)
		assert.Empty(t, rows[0].ToDomain)
		assert.Equal(t, map[string]int64{"sign_in_code_text sent project": 1}, w.messagesCounted(ctx))
	})
	t.Run("nothing can be sent", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		w.relay.route = FromNone
		_, err := w.Now(ctx, "sign_in_code", identity.Told{Typed: tellingAliceHome}, secret)
		_ = tellingRefused(t, err, refusal.MailNotSetUp)
	})
	t.Run("inside a transaction", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		err := w.DB.InTx(ctx, func(ctx context.Context) error {
			_, err := w.Now(ctx, "sign_in_code", identity.Told{Typed: tellingAliceHome}, secret)
			return err
		})
		require.ErrorContains(t, err, "transaction")
		assert.Zero(t, w.relay.tries())
	})

	for name, c := range map[string]struct {
		kind   string
		typed  string
		secret map[string]string
		says   string
	}{
		"a kind that is not listed": {kind: "sign_in_word", typed: tellingAliceHome, secret: secret, says: "sign_in_word"},
		"news":                      {kind: "way_added", typed: tellingAliceHome, says: "way_added"},
		"no address":                {kind: "sign_in_code", secret: secret, says: "no address"},
		"no code":                   {kind: "sign_in_code", typed: tellingAliceHome, says: "code"},
	} {
		t.Run(name+" is an error", func(t *testing.T) {
			t.Parallel()
			w, ctx := newTellingWorld(t)
			_, err := w.Now(ctx, c.kind, identity.Told{Typed: c.typed}, c.secret)
			require.ErrorContains(t, err, c.says)
			assert.NotContains(t, err.Error(), tellingCode)
			assert.NotContains(t, err.Error(), "@")
			assert.Zero(t, w.relay.tries())
			assert.Empty(t, w.messages(ctx))
		})
	}
}

func TestPost(t *testing.T) {
	t.Parallel()
	drawn := identity.Drawn{From: "Acme <" + tellingHost + ">", Subject: "A test", Text: "This is a test.", HTML: "<p>This is a test.</p>", Language: "de"}
	test := identity.Outgoing{Kind: "sign_in_code", UserID: "alice", ToAddress: tellingAliceHome}

	for name, id := range map[string]string{"with an id": identity.NewID(), "without one": ""} {
		t.Run("a test message arrives and has a row, "+name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newTellingWorld(t)
			m := test
			m.ID = id
			require.NoError(t, w.Post(ctx, m, drawn))
			took := w.relay.took()
			require.Len(t, took, 1)
			assert.Equal(t, "This is a test.", took[0].Text)
			assert.Equal(t, tellingAliceHome, took[0].To)

			rows := w.messages(ctx)
			require.Len(t, rows, 1)
			assert.Equal(t, took[0].ID, rows[0].ID)
			if id != "" {
				assert.Equal(t, id, rows[0].ID)
			}
			assert.JSONEq(t, `{}`, string(rows[0].Fields))
			rows[0].ID, rows[0].Fields = "", nil
			assert.Equal(t, identity.Outgoing{
				ProjectID: identity.ProjectOf(ctx).ID, Kind: "sign_in_code", Channel: byMail, UserID: "alice",
				ToDigest: messageDigest(w.Key, identity.ProjectOf(ctx).ID, tellingAliceHome), ToDomain: "mail.example",
				Language: "de", SentFrom: drawn.From, CreatedAtMs: tellingStart, NextTryAtMs: tellingStart, Tries: 1, SentAtMs: tellingStart,
			}, rows[0])
		})
	}
	t.Run("a text goes by sms alone", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		w.phones.channels, w.phones.whose = []string{byApp, bySMS}, FromHost
		m := identity.Outgoing{Kind: "sign_in_code_text", ToAddress: tellingPhone}
		require.NoError(t, w.Post(ctx, m, identity.Drawn{From: "Acme", Text: "This is a test.", Language: "en"}))
		assert.Equal(t, []string{bySMS + ": " + tellingPhone + "|Acme|This is a test."}, w.phones.asked)

		w.phones.channels = []string{byApp}
		err := w.Post(ctx, m, identity.Drawn{From: "Acme", Text: "This is a test.", Language: "en"})
		_ = tellingRefused(t, err, refusal.TextNotSetUp)
		assert.Len(t, w.messages(ctx), 1)
	})
	t.Run("no sender", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		ctx = tellingLook(ctx, tellingNoSender)
		_ = tellingRefused(t, w.Post(ctx, test, drawn), refusal.MailNotSetUp)
		assert.Zero(t, w.relay.tries())
	})
	t.Run("an address that mail came back from", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		w.reported(ctx, tellingAliceHome, Bounced)
		tellingUntil(t, w.Post(ctx, test, drawn), tellingStart+tellingDay)
		m := test
		m.Kind = "way_added" // whose reader is told all the same when it is no test
		tellingUntil(t, w.Post(ctx, m, drawn), tellingStart+tellingDay)
		assert.Zero(t, w.relay.tries())
	})
	t.Run("a kind that is not listed is an error", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		require.ErrorContains(t, w.Post(ctx, identity.Outgoing{Kind: "test", ToAddress: tellingAliceHome}, drawn), `"test"`)
	})
	t.Run("inside a transaction", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		err := w.DB.InTx(ctx, func(ctx context.Context) error { return w.Post(ctx, test, drawn) })
		require.ErrorContains(t, err, "transaction")
		assert.Zero(t, w.relay.tries())
	})
}

func TestHandOverKeepsWhatWent(t *testing.T) {
	t.Parallel()
	drawn := identity.Drawn{From: "Acme <" + tellingHost + ">", Subject: "Your code", Text: tellingCode, Language: "en"}
	secret := map[string]string{"code": tellingCode}
	message := func(ctx context.Context, w *tellingWorld) identity.Outgoing {
		projectID := identity.ProjectOf(ctx).ID
		return identity.Outgoing{
			ID: identity.NewID(), ProjectID: projectID, Kind: "sign_in_code", Channel: byMail, ToAddress: tellingAliceHome,
			ToDigest: messageDigest(w.Key, projectID, tellingAliceHome), ToDomain: "mail.example", Fields: json.RawMessage(`{}`),
			CreatedAtMs: tellingStart, NextTryAtMs: tellingStart,
		}
	}
	kept := func(ctx context.Context, w *tellingWorld) []string {
		ids := []string{}
		for _, m := range w.messages(ctx) {
			ids = append(ids, m.ID)
		}
		return ids
	}

	t.Run("taken", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		m := message(ctx, w)
		_, err := w.handOver(ctx, m, drawn, FromHost, secret)
		require.NoError(t, err)
		assert.Equal(t, []string{m.ID}, kept(ctx, w))
		assert.Equal(t, map[string]int64{"sign_in_code sent host": 1}, w.messagesCounted(ctx))
	})
	t.Run("not taken", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		w.relay.refuses(errTelling)
		_, err := w.handOver(ctx, message(ctx, w), drawn, FromHost, secret)
		_ = tellingRefused(t, err, refusal.RelayRefused)
		assert.Empty(t, kept(ctx, w))
		assert.Empty(t, w.messagesCounted(ctx))
	})
	t.Run("no such mailbox", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		w.relay.refuses(email.ErrNoMailbox)
		_, err := w.handOver(ctx, message(ctx, w), drawn, FromHost, secret)
		tellingUntil(t, err, tellingStart+tellingDay)
		assert.Empty(t, kept(ctx, w))
		assert.NotNil(t, w.known(ctx, tellingAliceHome))
	})
	t.Run("a text without a name leaves under the number of the account", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		w.phones.channels, w.phones.whose = []string{bySMS}, FromHost
		m := message(ctx, w)
		m.Kind, m.Channel, m.ToAddress, m.ToDomain = "sign_in_code_text", byText, tellingPhone, ""
		sent, err := w.handOver(ctx, m, identity.Drawn{Text: tellingCode, Language: "en"}, FromHost, secret)
		require.NoError(t, err)
		assert.Empty(t, sent.SentFrom)
		assert.Equal(t, []string{bySMS + ": " + tellingPhone + "||" + tellingCode}, w.phones.asked)
		assert.Equal(t, []string{m.ID}, kept(ctx, w))
	})
	t.Run("a mail under no address", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		_, err := w.handOver(ctx, message(ctx, w), identity.Drawn{Text: tellingCode}, FromHost, secret)
		_ = tellingRefused(t, err, refusal.MailNotSetUp)
		assert.Zero(t, w.relay.tries())
	})
	t.Run("the row cannot be written, and the message has gone all the same", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		w, ctx := newTellingWorld(t, cut.Into)
		cut.When(func(sql string) storetest.Fate {
			if strings.Contains(sql, "INSERT INTO outgoing_messages") {
				return storetest.Lost
			}
			return storetest.Answered
		})
		_, err := w.handOver(ctx, message(ctx, w), drawn, FromHost, secret)
		require.NoError(t, err)
		assert.Len(t, w.relay.took(), 1)
		cut.When(nil)
		assert.Empty(t, kept(ctx, w))
		assert.Len(t, w.lines.FilterMessage("message_unkept").All(), 1)
		assert.Equal(t, map[string]int64{"sign_in_code sent host": 1, "sign_in_code unkept host": 1}, w.messagesCounted(ctx))
	})
	t.Run("whoever asked goes away while the relay thinks", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		asked, leave := context.WithCancel(ctx)
		w.relay.answers(func(context.Context, email.Message) error { leave(); return nil })
		m := message(ctx, w)
		_, err := w.handOver(asked, m, drawn, FromHost, secret)
		require.NoError(t, err)
		assert.Equal(t, []string{m.ID}, kept(ctx, w))
	})
	t.Run("they go away and there is no such mailbox", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		asked, leave := context.WithCancel(ctx)
		w.relay.answers(func(context.Context, email.Message) error { leave(); return email.ErrNoMailbox })
		_, err := w.handOver(asked, message(ctx, w), drawn, FromHost, secret)
		tellingUntil(t, err, tellingStart+tellingDay)
		assert.NotNil(t, w.known(ctx, tellingAliceHome))
	})
	t.Run("that it came back cannot be kept", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		w.relay.refuses(email.ErrNoMailbox)
		w.events.err = errTelling
		m := message(ctx, w)
		m.UserID = "alice"
		_, err := w.handOver(ctx, m, drawn, FromHost, secret)
		require.ErrorIs(t, err, errTelling)
		assert.Nil(t, w.known(ctx, tellingAliceHome))
	})
}

func TestUnreachable(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		reason string
		later  int64
		want   int64
	}{
		"nothing is known":           {},
		"mail came back today":       {reason: Bounced, want: tellingStart + tellingDay},
		"a moment before it is over": {reason: Bounced, later: tellingDay - 1, want: tellingStart + tellingDay},
		"at the moment it is over":   {reason: Bounced, later: tellingDay},
		"its reader did not want it": {reason: Complained},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newTellingWorld(t)
			w.reported(ctx, tellingBobHome, Bounced)
			if c.reason != "" {
				w.reported(ctx, tellingAliceHome, c.reason)
			}
			w.clock.Add(c.later)
			got, err := w.Unreachable(ctx, "Alice@Mail.example")
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}
	t.Run("in a project that keeps digests alone, also after a change of keys", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		digests := [][]byte{[]byte("under the key in use"), []byte("under the key before")}
		w.Digests = tellingDigests{digests: digests}
		_, err := w.Undeliverable.Mark(ctx, identity.Undeliverable{
			ProjectID: identity.ProjectOf(ctx).ID, ToDigest: digests[1], Domain: "mail.example", Reason: Bounced, UpdatedAtMs: w.now(),
		})
		require.NoError(t, err)
		got, err := w.Unreachable(ctx, tellingAliceHome)
		require.NoError(t, err)
		assert.Equal(t, tellingStart+tellingDay, got)
	})
	t.Run("the digests cannot be made", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		w.Digests = tellingDigests{err: errTelling}
		_, err := w.Unreachable(ctx, tellingAliceHome)
		require.ErrorIs(t, err, errTelling)
	})
}

func TestSends(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		look  func(*identity.Project)
		route string
		state string
		want  bool
	}{
		"the host's address":    {route: FromHost, want: true},
		"its own address":       {look: tellingOwnSender, route: FromProject, state: SenderReady, want: true},
		"no relay":              {look: tellingOwnSender, route: FromNone, state: SenderReady},
		"one that is not ready": {look: tellingOwnSender, route: FromProject, state: SenderNotReady, want: true},
		"nothing to send under": {look: func(p *identity.Project) { p.Look.Source = "own" }, route: FromHost},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newTellingWorld(t)
			ctx = tellingLook(ctx, c.look)
			w.relay.route = c.route
			if c.state != "" {
				w.sender(ctx, c.state)
			}
			got, err := w.Sends(ctx)
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}
	t.Run("whose relay it is cannot be read", func(t *testing.T) {
		t.Parallel()
		w, ctx := newTellingWorld(t)
		w.relay.broken = errTelling
		_, err := w.Sends(ctx)
		require.ErrorIs(t, err, errTelling)
	})
}
