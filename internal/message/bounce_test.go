package message

import (
	"context"
	"errors"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
)

const bounceAddress = "alcie@acme.example"

// bounceSent writes a message that went to an address just now, and returns it.
func bounceSent(ctx context.Context, t *testing.T, w *reportsWorld, address string, change ...func(*identity.Outgoing)) identity.Outgoing {
	t.Helper()
	digests, err := w.digestsOf(ctx, address)
	require.NoError(t, err)
	m := identity.Outgoing{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, Kind: "sign_in_code", Channel: byMail,
		ToDigest: digests[0], ToDomain: domainOf(address), Language: "en", Fields: []byte(`{}`), SentFrom: reportsHost,
		CreatedAtMs: w.now(), SentAtMs: w.now(),
	}
	for _, c := range change {
		c(&m)
	}
	added, err := w.Outgoing.Add(ctx, m)
	require.NoError(t, err)
	require.True(t, added)
	return m
}

// bounceKnown returns what is known against an address, or nil.
func bounceKnown(ctx context.Context, t *testing.T, w *reportsWorld, address string) *identity.Undeliverable {
	t.Helper()
	digests, err := w.digestsOf(ctx, address)
	require.NoError(t, err)
	known, err := w.Undeliverable.Of(ctx, identity.ProjectOf(ctx).ID, digests)
	require.NoError(t, err)
	return known
}

// bounceRefused asserts that a code was refused as mail does not reach its address, and until when.
func bounceRefused(t *testing.T, err error, untilMs int64) {
	t.Helper()
	refused := reportsRefused(t, err, connect.CodeFailedPrecondition, refusal.AddressUnreachable)
	details, is := refused.Detail.(*identitypb.AddressUnreachableDetails)
	require.True(t, is, "the refusal says when to try again")
	assert.Equal(t, untilMs, details.GetTryAgainAt().AsTime().UnixMilli())
}

func TestUndelivered(t *testing.T) {
	t.Parallel()
	code := func(ctx context.Context, w *reportsWorld, address string) (identity.Outgoing, error) {
		return w.Now(ctx, "sign_in_code", identity.Told{Typed: address, Language: "en"}, map[string]string{"code": "123456"})
	}

	t.Run("the next code to an address whose mail came back is refused, with the time", func(t *testing.T) {
		t.Parallel()
		w, ctx := newReportsWorld(t)
		sent, err := code(ctx, w, bounceAddress)
		require.NoError(t, err)
		require.NoError(t, w.Undelivered(ctx, "", sent.ID, Bounced, "550 5.1.1 <"+bounceAddress+">: no such user"))

		_, err = code(ctx, w, bounceAddress)
		bounceRefused(t, err, reportsStart+reportsDay)
		assert.Len(t, w.relay.messages(), 1, "the relay got the first only")
		assert.Equal(t, "550 5.1.1 <address>: no such user", bounceKnown(ctx, t, w, bounceAddress).Detail)

		_, err = code(ctx, w, "alice@acme.example")
		require.NoError(t, err)
		w.later(1)
		_, err = code(ctx, w, bounceAddress)
		require.NoError(t, err, "a day later it is tried again")

		lines := w.logs.FilterMessage("message_reported").All()
		require.Len(t, lines, 1)
		assert.Equal(t, map[string]any{
			"message_id": sent.ID, "kind": "sign_in_code", "outcome": "bounced", "until_ms": reportsStart + reportsDay,
		}, lines[0].ContextMap())
	})
	t.Run("the same report twice counts once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newReportsWorld(t)
		sent := bounceSent(ctx, t, w, bounceAddress)
		require.NoError(t, w.Undelivered(ctx, "", sent.ID, Bounced, ""))
		first := bounceKnown(ctx, t, w, bounceAddress)
		w.clock.Add(1000)
		require.NoError(t, w.Undelivered(ctx, "", sent.ID, Bounced, ""))
		require.NoError(t, w.Undelivered(ctx, "", sent.ID, Complained, ""), "and no other word on it is taken")
		assert.Equal(t, first, bounceKnown(ctx, t, w, bounceAddress))
		assert.EqualValues(t, 1, first.Times)
	})
	t.Run("the third in 30 days holds it back for 30 days", func(t *testing.T) {
		t.Parallel()
		w, ctx := newReportsWorld(t)
		for range 3 {
			w.later(2)
			require.NoError(t, w.Undelivered(ctx, "", bounceSent(ctx, t, w, bounceAddress).ID, Bounced, ""))
		}
		_, err := code(ctx, w, bounceAddress)
		bounceRefused(t, err, w.now()+30*reportsDay)
	})
	t.Run("somebody who did not want a mail gets no news of their place, and the code they ask for", func(t *testing.T) {
		t.Parallel()
		w, ctx := newReportsWorld(t)
		beta := w.company(ctx, t, "Beta")
		dana := w.person(ctx, t, beta, "dana@acme.example", "member")
		unwanted := bounceSent(ctx, t, w, "dana@acme.example", func(m *identity.Outgoing) {
			m.Kind, m.UserID, m.TenantID = "place_paused", dana, beta
		})
		require.NoError(t, w.Undelivered(ctx, "", unwanted.ID, Complained, ""))

		require.NoError(t, w.DB.InTx(ctx, func(ctx context.Context) error {
			return w.Tell(ctx, "place_restored", identity.Told{EventID: identity.NewID(), UserID: dana, TenantID: beta})
		}))
		_, err := w.Send(ctx)
		require.NoError(t, err)
		assert.Empty(t, w.relay.messages())
		_, err = code(ctx, w, "dana@acme.example")
		require.NoError(t, err)
		assert.Len(t, w.relay.messages(), 1)
	})
	t.Run("the id as it stands in the head of the mail", func(t *testing.T) {
		t.Parallel()
		w, ctx := newReportsWorld(t)
		sent := bounceSent(ctx, t, w, bounceAddress)
		require.NoError(t, w.Undelivered(ctx, "", "<"+sent.ID+"@example.com>", Bounced, ""))
		assert.NotNil(t, bounceKnown(ctx, t, w, bounceAddress))
	})
	t.Run("a message of the project the call names", func(t *testing.T) {
		t.Parallel()
		w, ctx := newReportsWorld(t)
		named := w.project(storetest.Project(t, w.DB))
		sent := bounceSent(named, t, w, bounceAddress)
		require.NoError(t, w.Undelivered(ctx, identity.ProjectOf(named).ID, sent.ID, Bounced, ""))
		assert.NotNil(t, bounceKnown(named, t, w, bounceAddress))
		assert.Nil(t, bounceKnown(ctx, t, w, bounceAddress))
	})
	t.Run("a message of another project, and one nobody sent, change nothing and answer the same", func(t *testing.T) {
		t.Parallel()
		w, ctx := newReportsWorld(t)
		other := w.project(storetest.Project(t, w.DB))
		for _, id := range []string{bounceSent(other, t, w, bounceAddress).ID, identity.NewID()} {
			require.NoError(t, w.Undelivered(ctx, "", id, Bounced, ""))
		}
		assert.Nil(t, bounceKnown(ctx, t, w, bounceAddress))
		assert.Nil(t, bounceKnown(other, t, w, bounceAddress))
		assert.Empty(t, w.events.of("address.unreachable"))
		assert.Equal(t, 2, w.logs.FilterMessage("message_report_passed_over").Len())
	})
	t.Run("two servers at the same moment count it once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newReportsWorld(t)
		other := w.second()
		sent := bounceSent(ctx, t, w, bounceAddress, func(m *identity.Outgoing) { m.UserID = "alice" })
		for _, err := range reportsAtOnce(
			func() error { return w.Undelivered(ctx, "", sent.ID, Bounced, "") },
			func() error { return other.Undelivered(ctx, "", sent.ID, Bounced, "") },
		) {
			require.NoError(t, err)
		}
		assert.EqualValues(t, 1, bounceKnown(ctx, t, w, bounceAddress).Times)
		assert.Len(t, w.events.of("address.unreachable"), 1)
	})

	for name, given := range map[string]struct{ id, outcome string }{
		"no outcome":                    {"1234", ""},
		"an outcome there is not":       {"1234", "delivered"},
		"no id":                         {"", Bounced},
		"what can be no id of our mail": {"<@example.com>", Bounced},
	} {
		t.Run(name+" is refused", func(t *testing.T) {
			t.Parallel()
			w, ctx := newReportsWorld(t)
			_ = reportsRefused(t, w.Undelivered(ctx, "", given.id, given.outcome, ""), connect.CodeInvalidArgument, refusal.DeliveryReport)
		})
	}
}

func TestMessageOf(t *testing.T) {
	t.Parallel()
	const id = "0198c7a2-5b1e-7c43-9d0a-3f6e1b2c4d5e"
	for name, tc := range map[string]struct{ given, want string }{
		"the id":                              {id, id},
		"the header of the mail":              {"<" + id + "@acme.example>", id},
		"the header without its brackets":     {id + "@acme.example", id},
		"spaces around it":                    {"  <" + id + "@acme.example>\r\n", id},
		"nothing":                             {"", ""},
		"spaces alone":                        {" \t ", ""},
		"a domain alone":                      {"@acme.example", ""},
		"a domain alone in brackets":          {"<@acme.example>", ""},
		"the longest there may be":            {strings.Repeat("a", 128), strings.Repeat("a", 128)},
		"longer than any":                     {strings.Repeat("a", 129), ""},
		"ten thousand characters":             {strings.Repeat("a", 10_000), ""},
		"a line break inside":                 {"0198c7a2\n5b1e", ""},
		"a space inside":                      {"0198c7a2 5b1e", ""},
		"a letter that is in no id of a mail": {"0198c7a2é", ""},
		"two ids":                             {"<" + id + "@acme.example> <" + id + "@acme.example>", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, messageOf(tc.given))
		})
	}
}

func TestCannotReach(t *testing.T) {
	t.Parallel()
	mark := func(ctx context.Context, w *reportsWorld, m identity.Outgoing) (untilMs int64, err error) {
		err = w.DB.InTx(ctx, func(ctx context.Context) error {
			untilMs, err = w.cannotReach(ctx, m, Bounced, "550 5.1.1 <"+bounceAddress+">: no such user")
			return err
		})
		return untilMs, err
	}

	t.Run("a message of an account is kept without its address, and told once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newReportsWorld(t)
		project := identity.ProjectOf(ctx).ID
		m := bounceSent(ctx, t, w, bounceAddress, func(m *identity.Outgoing) { m.UserID, m.TenantID = "alice", "beta" })
		untilMs, err := mark(ctx, w, m)
		require.NoError(t, err)
		assert.Equal(t, reportsStart+reportsDay, untilMs)
		assert.Equal(t, &identity.Undeliverable{
			ProjectID: project, ToDigest: m.ToDigest, Domain: "acme.example", Reason: "bounced", Times: 1,
			UntilMs: untilMs, Detail: "550 5.1.1 <address>: no such user", UpdatedAtMs: reportsStart,
		}, bounceKnown(ctx, t, w, bounceAddress))
		assert.Equal(t, []identity.Event{
			{ProjectID: project, Type: "address.unreachable", UserID: "alice", TenantID: "beta"},
		}, w.events.of("address.unreachable"))
		assert.EqualValues(t, 1, w.number(ctx, t, "identity_message_reports_total", "outcome", "bounced"))
	})
	t.Run("a message that the relay refused at once still has its address", func(t *testing.T) {
		t.Parallel()
		w, ctx := newReportsWorld(t)
		_, err := mark(ctx, w, identity.Outgoing{ID: identity.NewID(), Kind: "sign_in_code", ToAddress: "Alcie@ACME.example"})
		require.NoError(t, err)
		known := bounceKnown(ctx, t, w, bounceAddress)
		require.NotNil(t, known)
		assert.Equal(t, "acme.example", known.Domain)
		assert.Empty(t, w.events.of("address.unreachable"), "nobody's account is known")
	})
	t.Run("what is rolled back leaves nothing", func(t *testing.T) {
		t.Parallel()
		w, ctx := newReportsWorld(t)
		m := bounceSent(ctx, t, w, bounceAddress, func(m *identity.Outgoing) { m.UserID = "alice" })
		stopped := errors.New("stopped")
		require.ErrorIs(t, w.DB.InTx(ctx, func(ctx context.Context) error {
			if _, err := w.cannotReach(ctx, m, Bounced, ""); err != nil {
				return err
			}
			return stopped
		}), stopped)
		assert.Nil(t, bounceKnown(ctx, t, w, bounceAddress))
		assert.Empty(t, w.events.of("address.unreachable"))
		assert.Zero(t, w.number(ctx, t, "identity_message_reports_total", "outcome", "bounced"))
	})
}

func TestSweepUndeliverable(t *testing.T) {
	t.Parallel()
	w, ctx := newReportsWorld(t)
	report := func(ctx context.Context, address, outcome string) {
		require.NoError(t, w.Undelivered(ctx, "", bounceSent(ctx, t, w, address).ID, outcome, ""))
	}
	other := w.project(storetest.Project(t, w.DB))
	report(ctx, "old@acme.example", Bounced)
	report(ctx, "unwanted@acme.example", Complained)
	report(other, "old@acme.example", Bounced)
	w.later(1)
	report(ctx, "a.month@acme.example", Bounced)
	w.later(28)
	report(ctx, "yesterday@acme.example", Bounced)
	w.later(2)
	report(ctx, "running@acme.example", Bounced)

	n, err := w.SweepUndeliverable(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	assert.Nil(t, bounceKnown(ctx, t, w, "old@acme.example"))
	for _, stays := range []string{"unwanted@acme.example", "a.month@acme.example", "yesterday@acme.example", "running@acme.example"} {
		assert.NotNil(t, bounceKnown(ctx, t, w, stays), stays)
	}
	assert.NotNil(t, bounceKnown(other, t, w, "old@acme.example"), "another project's is its own to sweep")
}
