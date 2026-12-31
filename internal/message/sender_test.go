package message

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
)

const (
	sendersDomain  = "acme.example"
	sendersAddress = "hello@acme.example"
	sendersKeyName = "s1._domainkey.acme.example"
	sendersKey     = "v=DKIM1; k=rsa; p=MIGfMA0G"
	sendersSPF     = "v=spf1 include:spf.example.com ~all"
	sendersPolicy  = "v=DMARC1; p=none"
)

// errSendersZone is a name server that was asked in vain. Its text has what no line of a log may have.
var errSendersZone = &net.DNSError{Err: "i/o timeout", Name: sendersDomain, Server: "192.0.2.53:53", IsTimeout: true}

// sendersFound is what a check for the host's relay keeps of a domain, as far as anything reads it again. A check for a
// relay of the project's own keeps sendersFoundOwn.
var (
	sendersFound    = json.RawMessage(`[{"record":"ownership"},{"record":"spf"},{"record":"dkim"},{"record":"dmarc"}]`)
	sendersFoundOwn = json.RawMessage(`[{"record":"ownership"},{"record":"dmarc"}]`)
)

// newSendersWorld returns the service with a project in the host's look that names an address of its own, on a domain
// that has every record.
func newSendersWorld(t *testing.T) (*reportsWorld, context.Context) {
	t.Helper()
	w, ctx := newReportsWorld(t)
	w.domains.set(sendersDomain, true)
	w.zone.set(sendersDomain, sendersSPF)
	w.zone.set(sendersKeyName, sendersKey)
	w.zone.set("s1.dkim.example.com", sendersKey)
	w.zone.set("_dmarc."+sendersDomain, sendersPolicy)
	return w, w.project(ctx, sendersNamed)
}

func sendersNamed(look *identity.ProjectLook) {
	look.SenderAddress, look.SenderName, look.ReplyTo = sendersAddress, "Acme", "help@acme.example"
}

// sendersFrom has a code sent, and returns the address it left under.
func sendersFrom(ctx context.Context, t *testing.T, w *reportsWorld) string {
	t.Helper()
	before := len(w.relay.messages())
	_, err := w.Now(ctx, "sign_in_code", identity.Told{Typed: "alice@acme.example", Language: "en"}, map[string]string{"code": "123456"})
	require.NoError(t, err)
	took := w.relay.messages()
	require.Len(t, took, before+1)
	return took[before].From
}

// sendersKnow writes what a check found of the project's domain at a time.
func sendersKnow(ctx context.Context, t *testing.T, w *reportsWorld, state string, atMs int64) {
	t.Helper()
	_, err := w.Senders.Save(ctx, identity.SenderDomain{
		ProjectID: identity.ProjectOf(ctx).ID, Domain: sendersDomain, State: state, Findings: sendersFound, CheckedAtMs: atMs,
	})
	require.NoError(t, err)
}

// sendersState returns the state of the project's domain, or empty where it was never looked up.
func sendersState(ctx context.Context, t *testing.T, w *reportsWorld) string {
	t.Helper()
	d, err := w.Senders.Of(ctx, identity.ProjectOf(ctx).ID, sendersDomain)
	require.NoError(t, err)
	if d == nil {
		return ""
	}
	return d.State
}

// sendersFailed are the records that did not pass, in their order.
func sendersFailed(findings []Finding) []string {
	var failed []string
	for _, f := range findings {
		if !f.OK {
			failed = append(failed, f.Record)
		}
	}
	return failed
}

func TestSenderNow(t *testing.T) {
	t.Parallel()
	hosts := identity.ProjectLook{Source: "host_default", SenderAddress: sendersAddress}
	own := identity.ProjectLook{Source: "project", SenderAddress: sendersAddress}
	for name, tc := range map[string]struct {
		look                 identity.ProjectLook
		state, route, host   string
		wantAddress, wantWho string
	}{
		"ready": {hosts, SenderReady, FromHost, reportsHost, sendersAddress, FromProject},
		"ready, through a relay of the project's":   {own, SenderReady, FromProject, reportsHost, sendersAddress, FromProject},
		"not ready, in the host's look":             {hosts, SenderNotReady, FromHost, reportsHost, reportsHost, FromHost},
		"never checked, in the host's look":         {hosts, SenderNone, FromHost, reportsHost, reportsHost, FromHost},
		"not ready, in a look of its own":           {own, SenderNotReady, FromHost, reportsHost, reportsHost, FromHost},
		"never checked, in a look of its own":       {own, SenderNone, FromHost, reportsHost, reportsHost, FromHost},
		"not ready, through the project's relay":    {own, SenderNotReady, FromProject, reportsHost, reportsHost, FromHost},
		"not ready, and the server has no address":  {own, SenderNotReady, FromHost, "", "", FromNone},
		"none named, in the host's look":            {identity.ProjectLook{Source: "host_default"}, SenderNone, FromHost, reportsHost, reportsHost, FromHost},
		"none named, in a look of its own":          {identity.ProjectLook{Source: "project"}, SenderNone, FromHost, reportsHost, "", FromNone},
		"the host's look, and the host has no name": {hosts, SenderNotReady, FromHost, "", "", FromNone},
		"mail is off": {hosts, SenderReady, FromNone, reportsHost, "", FromNone},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			address, whose := senderNow(tc.look, tc.state, tc.route, tc.host)
			assert.Equal(t, tc.wantAddress, address)
			assert.Equal(t, tc.wantWho, whose)
		})
	}
}

func TestInUse(t *testing.T) {
	t.Parallel()
	w, ctx := newSendersWorld(t)
	assertInUse := func(ctx context.Context, wantAddress, wantWhose string) {
		t.Helper()
		address, whose, err := w.InUse(ctx)
		require.NoError(t, err)
		assert.Equal(t, wantAddress, address)
		assert.Equal(t, wantWhose, whose)
	}

	assertInUse(ctx, reportsHost, FromHost)
	sendersKnow(ctx, t, w, SenderReady, 1000)
	assertInUse(ctx, sendersAddress, FromProject)
	assertInUse(w.project(ctx, func(look *identity.ProjectLook) { look.SenderAddress = "Hello@ACME.example" }), "Hello@ACME.example", FromProject)
	sendersKnow(ctx, t, w, SenderNotReady, 2000)
	assertInUse(ctx, reportsHost, FromHost)
	assertInUse(w.project(ctx), reportsHost, FromHost)

	// What the project's settings show as its sender is then the host's own.
	hosts := w.project(ctx, func(look *identity.ProjectLook) { look.SenderAddress = reportsHost })
	assertInUse(hosts, reportsHost, FromHost)
	w.relay.through(FromNone)
	assertInUse(hosts, "", FromNone)
}

// A project's own sender that is not ready never holds its mail: it leaves under the server's address until then.
func TestASenderThatIsNotReady(t *testing.T) {
	t.Parallel()
	own := func(address string) func(*identity.ProjectLook) {
		return func(look *identity.ProjectLook) {
			sendersNamed(look)
			look.Source, look.SenderAddress = "project", address
		}
	}
	for name, route := range map[string]string{"through the server's relay": FromHost, "through a relay of its own": FromProject} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newSendersWorld(t)
			w.relay.through(route)
			assert.Equal(t, reportsHost, sendersFrom(w.project(ctx, own(sendersAddress)), t, w))
			assert.Equal(t, 1, w.relay.server, "it goes by the relay that takes the address")
		})
	}
	t.Run("through a relay of its own, on a server that has none", func(t *testing.T) {
		t.Parallel()
		w, ctx := newSendersWorld(t)
		w.relay.through(FromProject)
		w.Relay.Delivers = false
		ctx = w.project(ctx, own(sendersAddress))

		_, err := w.Now(ctx, "sign_in_code", identity.Told{Typed: "alice@acme.example", Language: "en"}, map[string]string{"code": "123456"})
		_ = tellingRefused(t, err, refusal.MailNotSetUp)
		assert.Empty(t, w.relay.messages(), "its server is not handed mail under the server's address")
		sender, err := w.CheckSender(ctx, "")
		require.NoError(t, err)
		assert.Equal(t, FromProject, sender.UsedNow, "once its own is ready the mail leaves under that")
	})
	t.Run("what is no one address is never used, whatever its domain passed", func(t *testing.T) {
		t.Parallel()
		w, ctx := newSendersWorld(t)
		sendersKnow(ctx, t, w, SenderReady, 1000)
		assert.Equal(t, reportsHost, sendersFrom(w.project(ctx, own("eve@beta.example, "+sendersAddress)), t, w))
	})
}

func TestCheckSender(t *testing.T) {
	t.Parallel()

	t.Run("with every record there, the next mail leaves under the project's own address", func(t *testing.T) {
		t.Parallel()
		w, ctx := newSendersWorld(t)
		assert.Equal(t, reportsHost, sendersFrom(ctx, t, w))
		sender, err := w.CheckSender(ctx, "")
		require.NoError(t, err)
		assert.Equal(t, Sender{
			Address: sendersAddress, Name: "Acme", ReplyTo: "help@acme.example", State: SenderReady, UsedNow: FromProject,
			Findings: []Finding{
				{"ownership", true, sendersDomain + " identity-domain-verify=1234", sendersDomain + " identity-domain-verify=1234"},
				{"spf", true, sendersSPF, sendersDomain + " " + sendersSPF},
				{"dkim", true, sendersKey, sendersKeyName + " CNAME s1.dkim.example.com"},
				{"dmarc", true, sendersPolicy, "_dmarc." + sendersDomain + " " + sendersPolicy},
			},
			CheckedAtMs: reportsStart,
		}, sender)
		assert.Equal(t, sendersAddress, sendersFrom(ctx, t, w))
	})
	t.Run("with one missing it says which, and what to publish", func(t *testing.T) {
		t.Parallel()
		w, ctx := newSendersWorld(t)
		w.zone.set(sendersKeyName)
		sender, err := w.CheckSender(ctx, "")
		require.NoError(t, err)
		assert.Equal(t, SenderNotReady, sender.State)
		assert.Equal(t, FromHost, sender.UsedNow)
		assert.Equal(t, []string{"dkim"}, sendersFailed(sender.Findings))
		assert.Equal(t, Finding{Record: "dkim", Wanted: sendersKeyName + " CNAME s1.dkim.example.com"}, sender.Findings[2])
		assert.Equal(t, reportsHost, sendersFrom(ctx, t, w))
	})
	t.Run("a project that names none", func(t *testing.T) {
		t.Parallel()
		w, ctx := newSendersWorld(t)
		sender, err := w.CheckSender(w.project(ctx), "")
		require.NoError(t, err)
		assert.Equal(t, Sender{State: SenderNone, UsedNow: FromHost}, sender)
		assert.Zero(t, w.zone.lookups())
	})
	t.Run("asked again within a minute it says what it found", func(t *testing.T) {
		t.Parallel()
		w, ctx := newSendersWorld(t)
		first, err := w.CheckSender(ctx, "")
		require.NoError(t, err)
		asked := w.zone.lookups()
		w.zone.set(sendersKeyName)
		w.clock.Add(59_999)
		again, err := w.CheckSender(ctx, "")
		require.NoError(t, err)
		assert.Equal(t, first, again)
		assert.Equal(t, asked, w.zone.lookups())
		w.clock.Add(1)
		later, err := w.CheckSender(ctx, "")
		require.NoError(t, err)
		assert.Equal(t, SenderNotReady, later.State)
	})
	t.Run("a name server that gives no answer changes nothing", func(t *testing.T) {
		t.Parallel()
		w, ctx := newSendersWorld(t)
		_, err := w.CheckSender(ctx, "")
		require.NoError(t, err)
		w.clock.Add(60_000)
		w.zone.fail(sendersDomain, errSendersZone)
		_, err = w.CheckSender(ctx, "")
		_ = reportsRefused(t, err, connect.CodeUnavailable, refusal.SenderLookupFailed)
		assert.Equal(t, SenderReady, sendersState(ctx, t, w))
		assert.Equal(t, sendersAddress, sendersFrom(ctx, t, w))
		assert.Empty(t, w.events.of("sender.not_ready"))
	})
	t.Run("another project than the caller's", func(t *testing.T) {
		t.Parallel()
		w, ctx := newSendersWorld(t)
		console := w.project(storetest.Project(t, w.DB))
		sender, err := w.CheckSender(console, identity.ProjectOf(ctx).ID)
		require.NoError(t, err)
		assert.Equal(t, sendersAddress, sender.Address)
		assert.Equal(t, SenderReady, sendersState(ctx, t, w))
		assert.Empty(t, sendersState(console, t, w))
	})
	t.Run("a project that is not there", func(t *testing.T) {
		t.Parallel()
		w, ctx := newSendersWorld(t)
		_, err := w.CheckSender(ctx, "nobody's")
		_ = reportsRefused(t, err, connect.CodeNotFound, refusal.ProjectUnknown)
	})
}

// What a project's own relay needs is less than what the host's does, so a domain that passed for the one has not passed
// for the other.
func TestAMoveToTheHostsRelay(t *testing.T) {
	t.Parallel()
	// moved is a project whose domain was looked up for its own relay a second ago, and that has no SPF for the host's.
	moved := func(t *testing.T) (*reportsWorld, context.Context) {
		t.Helper()
		w, ctx := newSendersWorld(t)
		_, err := w.Senders.Save(ctx, identity.SenderDomain{
			ProjectID: identity.ProjectOf(ctx).ID, Domain: sendersDomain, State: SenderReady, Findings: sendersFoundOwn, CheckedAtMs: w.now() - 1000,
		})
		require.NoError(t, err)
		w.zone.set(sendersDomain)
		return w, ctx
	}
	t.Run("its mail does not leave there under its own address", func(t *testing.T) {
		t.Parallel()
		w, ctx := moved(t)
		assert.Equal(t, reportsHost, sendersFrom(ctx, t, w))
	})
	t.Run("asked at once, it is looked up again", func(t *testing.T) {
		t.Parallel()
		w, ctx := moved(t)
		sender, err := w.CheckSender(ctx, "")
		require.NoError(t, err)
		assert.Equal(t, SenderNotReady, sender.State)
		assert.Equal(t, FromHost, sender.UsedNow)
		assert.Equal(t, []string{recordSPF}, sendersFailed(sender.Findings))
	})
	t.Run("the next sweep does not wait for the day", func(t *testing.T) {
		t.Parallel()
		w, ctx := moved(t)
		w.zone.set(sendersDomain, sendersSPF)
		n, err := w.SweepSenders(ctx)
		require.NoError(t, err)
		assert.Equal(t, 1, n)
		assert.Equal(t, sendersAddress, sendersFrom(ctx, t, w))
		n, err = w.SweepSenders(ctx)
		require.NoError(t, err)
		assert.Zero(t, n)
	})
}

func TestCheckKeepsAndTells(t *testing.T) {
	t.Parallel()

	t.Run("only a domain that passed and no longer does is told of, and once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newSendersWorld(t)
		check := func(want string) {
			t.Helper()
			w.clock.Add(1000)
			d, err := w.check(ctx, sendersDomain)
			require.NoError(t, err)
			assert.Equal(t, want, d.State)
			assert.Equal(t, want, sendersState(ctx, t, w))
		}
		told := func() int { return len(w.events.of("sender.not_ready")) }

		w.zone.set(sendersKeyName)
		check(SenderNotReady)
		assert.Zero(t, told(), "it never passed")
		w.zone.set(sendersKeyName, sendersKey)
		check(SenderReady)
		check(SenderReady)
		assert.Zero(t, told())
		assert.Equal(t, 1, w.logs.FilterMessage("sender_ready").Len())

		w.zone.set(sendersDomain)
		w.zone.set("_dmarc." + sendersDomain)
		check(SenderNotReady)
		assert.Equal(t, []identity.Event{{ProjectID: identity.ProjectOf(ctx).ID, Type: "sender.not_ready"}}, w.events.of("sender.not_ready"))
		check(SenderNotReady)
		assert.Equal(t, 1, told())

		lines := w.logs.FilterMessage("sender_not_ready").All()
		require.Len(t, lines, 1)
		assert.Equal(t, map[string]any{
			"project_id": identity.ProjectOf(ctx).ID, "failed": []any{"spf", "dmarc"},
		}, lines[0].ContextMap())
	})
	t.Run("a name server that gives no answer leaves it ready", func(t *testing.T) {
		t.Parallel()
		w, ctx := newSendersWorld(t)
		sendersKnow(ctx, t, w, SenderReady, 1000)
		w.zone.fail("_dmarc."+sendersDomain, errSendersZone)
		_, err := w.check(ctx, sendersDomain)
		require.ErrorIs(t, err, errNoAnswer)
		assert.Equal(t, SenderReady, sendersState(ctx, t, w))
		assert.Empty(t, w.events.of("sender.not_ready"))
	})
	t.Run("two at the same moment tell once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newSendersWorld(t)
		sendersKnow(ctx, t, w, SenderReady, 1000)
		w.zone.set(sendersDomain)
		other := w.second()
		for _, err := range reportsAtOnce(
			func() error { _, err := w.check(ctx, sendersDomain); return err },
			func() error { _, err := other.check(ctx, sendersDomain); return err },
		) {
			require.NoError(t, err)
		}
		assert.Equal(t, SenderNotReady, sendersState(ctx, t, w))
		assert.Len(t, w.events.of("sender.not_ready"), 1)
	})
}

func TestRecords(t *testing.T) {
	t.Parallel()
	four := []string{"ownership", "spf", "dkim", "dmarc"}
	for name, tc := range map[string]struct {
		change  func(w *reportsWorld)
		domain  string
		route   string
		records []string
		failed  []string
	}{
		"all four":       {records: four},
		"no ownership":   {change: func(w *reportsWorld) { w.domains.set(sendersDomain, false) }, records: four, failed: []string{"ownership"}},
		"no SPF":         {change: func(w *reportsWorld) { w.zone.set(sendersDomain) }, records: four, failed: []string{"spf"}},
		"no DKIM":        {change: func(w *reportsWorld) { w.zone.set(sendersKeyName) }, records: four, failed: []string{"dkim"}},
		"no DMARC":       {change: func(w *reportsWorld) { w.zone.set("_dmarc." + sendersDomain) }, records: four, failed: []string{"dmarc"}},
		"no name at all": {domain: "beta.example", records: four, failed: four},
		"the relay is the project's own": {
			change: func(w *reportsWorld) { w.zone.set(sendersDomain); w.zone.set(sendersKeyName) },
			route:  FromProject, records: []string{"ownership", "dmarc"},
		},
		"a name below has the policy of the domain it is on": {
			change: func(w *reportsWorld) {
				w.domains.set("mail.acme.example", true)
				w.zone.set("mail.acme.example", sendersSPF)
				w.zone.set("s1._domainkey.mail.acme.example", sendersKey)
			},
			domain: "mail.acme.example", records: four,
		},
		"a policy of its own that says nothing is not made good by the one above": {
			change: func(w *reportsWorld) { w.zone.set("_dmarc.mail.acme.example", "v=DMARC1; p=") },
			domain: "mail.acme.example", records: four, failed: four,
		},
		"each key of the relay": {
			change: func(w *reportsWorld) {
				w.Relay.Keys = append(w.Relay.Keys, RelayKey{Name: "s2._domainkey", Target: "s2.dkim.example.com"})
				w.zone.set("s2.dkim.example.com", "v=DKIM1; p=MIGfMA0H")
			},
			records: []string{"ownership", "spf", "dkim", "dkim", "dmarc"}, failed: []string{"dkim"},
		},
		"the server does not say what its relay needs": {
			change:  func(w *reportsWorld) { w.Relay = Relay{From: reportsHost, Delivers: true} },
			records: four, failed: []string{"spf", "dkim"},
		},
		"one that is longer than any": {
			change: func(w *reportsWorld) {
				w.zone.set("_dmarc."+sendersDomain, sendersPolicy+"; "+strings.Repeat("a", recordBytes))
			},
			records: four, failed: []string{"dmarc"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newSendersWorld(t)
			domain, route := sendersDomain, FromHost
			if tc.domain != "" {
				domain = tc.domain
			}
			if tc.route != "" {
				route = tc.route
			}
			if tc.change != nil {
				tc.change(w)
			}
			findings, err := w.records(ctx, domain, route)
			require.NoError(t, err)
			records := make([]string, len(findings))
			for i, f := range findings {
				records[i] = f.Record
			}
			assert.Equal(t, tc.records, records)
			assert.Equal(t, tc.failed, sendersFailed(findings))
		})
	}

	t.Run("where the policy above is what counts, it is the one named", func(t *testing.T) {
		t.Parallel()
		w, ctx := newSendersWorld(t)
		findings, err := w.records(ctx, "mail.acme.example", FromProject)
		require.NoError(t, err)
		assert.Equal(t, Finding{"dmarc", true, sendersPolicy, "_dmarc.acme.example " + sendersPolicy}, findings[1])
	})
	t.Run("the server says nothing to copy that it does not know", func(t *testing.T) {
		t.Parallel()
		w, ctx := newSendersWorld(t)
		w.Relay = Relay{From: reportsHost, Delivers: true}
		findings, err := w.records(ctx, sendersDomain, FromHost)
		require.NoError(t, err)
		assert.Equal(t, []Finding{{Record: "spf"}, {Record: "dkim"}}, findings[1:3])
	})
	for _, name := range []string{sendersDomain, sendersKeyName, "s1.dkim.example.com", "_dmarc." + sendersDomain} {
		t.Run("no answer for "+name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newSendersWorld(t)
			w.zone.fail(name, errSendersZone)
			_, err := w.records(ctx, sendersDomain, FromHost)
			require.ErrorIs(t, err, errNoAnswer)
			assert.NotContains(t, err.Error(), sendersDomain)
			assert.NotContains(t, err.Error(), "192.0.2.53")
		})
	}
	t.Run("whose domain it is cannot be read", func(t *testing.T) {
		t.Parallel()
		w, ctx := newSendersWorld(t)
		w.domains.err = errors.New("the database is away")
		_, err := w.records(ctx, sendersDomain, FromHost)
		require.ErrorIs(t, err, w.domains.err)
		require.NotErrorIs(t, err, errNoAnswer)
	})
}

func TestTextsOf(t *testing.T) {
	t.Parallel()
	w, ctx := newSendersWorld(t)
	w.zone.set("long.example", strings.Repeat("a", 3*recordBytes), "with\x00nothing\xff")
	texts, err := w.textsOf(ctx, "long.example")
	require.NoError(t, err)
	require.Len(t, texts, 2)
	assert.Greater(t, len(texts[0]), recordBytes)
	assert.Less(t, len(texts[0]), recordBytes+10)
	assert.Equal(t, "withnothing", texts[1], "what a row can keep")

	texts, err = w.textsOf(ctx, "nobody.example")
	require.NoError(t, err)
	assert.Empty(t, texts)

	w.zone.fail("nobody.example", context.DeadlineExceeded)
	_, err = w.textsOf(ctx, "nobody.example")
	require.ErrorIs(t, err, errNoAnswer)
}

func TestSPFFinding(t *testing.T) {
	t.Parallel()
	const fresh = sendersDomain + " " + sendersSPF
	for name, tc := range map[string]struct {
		texts []string
		ok    bool
		found string
		want  string
	}{
		"there":                          {[]string{sendersSPF}, true, sendersSPF, fresh},
		"there, beside other texts":      {[]string{"a-site-verification=1", sendersSPF}, true, sendersSPF, fresh},
		"in capitals":                    {[]string{"V=SPF1 INCLUDE:SPF.EXAMPLE.COM -ALL"}, true, "V=SPF1 INCLUDE:SPF.EXAMPLE.COM -ALL", sendersDomain + " V=SPF1 INCLUDE:SPF.EXAMPLE.COM -ALL"},
		"without an end":                 {[]string{"v=spf1 include:spf.example.com"}, true, "v=spf1 include:spf.example.com", sendersDomain + " v=spf1 include:spf.example.com"},
		"none":                           {nil, false, "", fresh},
		"another text with a like start": {[]string{"v=spf10 include:spf.example.com ~all"}, false, "", fresh},
		"two": {
			[]string{sendersSPF, "v=spf1 -all"}, false, sendersSPF + "\nv=spf1 -all", fresh,
		},
		"of another relay": {
			[]string{"v=spf1 ip4:192.0.2.1 include:spf.beta.example -all"},
			false, "v=spf1 ip4:192.0.2.1 include:spf.beta.example -all",
			sendersDomain + " v=spf1 ip4:192.0.2.1 include:spf.beta.example include:spf.example.com -all",
		},
		"the relay is named as one that may not": {
			[]string{"v=spf1 -include:spf.example.com ~all"}, false, "v=spf1 -include:spf.example.com ~all", fresh,
		},
		"everybody may send": {
			[]string{"v=spf1 include:spf.example.com +all"}, false, "v=spf1 include:spf.example.com +all", fresh,
		},
		"everybody may send, without a sign": {
			[]string{"v=spf1 include:spf.example.com all"}, false, "v=spf1 include:spf.example.com all", fresh,
		},
		"the relay comes after the end": {
			[]string{"v=spf1 ~all include:spf.example.com"}, false, "v=spf1 ~all include:spf.example.com", fresh,
		},
		"it goes on at another name": {
			[]string{"v=spf1 mx redirect=spf.acme.example"},
			false, "v=spf1 mx redirect=spf.acme.example",
			sendersDomain + " v=spf1 mx include:spf.example.com redirect=spf.acme.example",
		},
		"nothing but its version": {
			[]string{"v=spf1"}, false, "v=spf1", sendersDomain + " v=spf1 include:spf.example.com",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, Finding{"spf", tc.ok, tc.found, tc.want}, spfFinding(sendersDomain, tc.texts, "spf.example.com"))
		})
	}
}

func TestDKIMFinding(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		found, relays []string
		ok            bool
	}{
		"the relay's key":               {[]string{sendersKey}, []string{sendersKey}, true},
		"the same key with spaces":      {[]string{"v=DKIM1;p=MIGf MA0G"}, []string{sendersKey}, true},
		"another key":                   {[]string{"v=DKIM1; k=rsa; p=MIGfMA0H"}, []string{sendersKey}, false},
		"a key that was taken back":     {[]string{"v=DKIM1; k=rsa; p="}, []string{sendersKey}, false},
		"none":                          {nil, []string{sendersKey}, false},
		"the relay's own name has none": {[]string{sendersKey}, nil, false},
		"both were taken back":          {[]string{"v=DKIM1; p="}, []string{"v=DKIM1; p="}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, Finding{"dkim", tc.ok, strings.Join(tc.found, "\n"), sendersKeyName + " CNAME s1.dkim.example.com"},
				dkimFinding(sendersKeyName, tc.found, "s1.dkim.example.com", tc.relays))
		})
	}
}

func TestDMARCFinding(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		texts []string
		ok    bool
	}{
		"none":                        {[]string{"v=DMARC1; p=none"}, true},
		"quarantine":                  {[]string{"v=DMARC1; p=quarantine; rua=mailto:dmarc@acme.example"}, true},
		"reject":                      {[]string{"v=DMARC1;p=reject"}, true},
		"in capitals":                 {[]string{"v=DMARC1; p=REJECT"}, true},
		"beside another text":         {[]string{"v=DMARC1; p=none", "a text"}, true},
		"without a policy":            {[]string{"v=DMARC1; rua=mailto:dmarc@acme.example"}, false},
		"a policy there is not":       {[]string{"v=DMARC1; p=maybe"}, false},
		"two":                         {[]string{"v=DMARC1; p=none", "v=DMARC1; p=reject"}, false},
		"no record":                   {nil, false},
		"its version is not in front": {[]string{"p=none; v=DMARC1"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := dmarcFinding(sendersDomain, tc.texts)
			assert.Equal(t, tc.ok, f.OK)
			assert.Equal(t, strings.Join(tc.texts, "\n"), f.Found)
			want := "_dmarc.acme.example v=DMARC1; p=quarantine"
			if tc.ok {
				want = "_dmarc.acme.example " + tc.texts[0]
			}
			assert.Equal(t, want, f.Wanted)
		})
	}
}

func TestSweepSenders(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		checkedMsAgo int64 // 0 for never
		change       func(ctx context.Context, w *reportsWorld) context.Context
		looked       int
		state        string
	}{
		"a day old":     {checkedMsAgo: reportsDay, looked: 1, state: SenderReady},
		"an hour old":   {checkedMsAgo: reportsDay / 24, state: SenderNotReady},
		"never checked": {looked: 1, state: SenderReady},
		"none named": {
			change: func(ctx context.Context, w *reportsWorld) context.Context { return w.project(ctx) },
		},
		"a name server gives no answer": {
			checkedMsAgo: reportsDay,
			change: func(ctx context.Context, w *reportsWorld) context.Context {
				w.zone.fail(sendersDomain, errSendersZone)
				return ctx
			},
			state: SenderNotReady,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newSendersWorld(t)
			if tc.checkedMsAgo > 0 {
				sendersKnow(ctx, t, w, SenderNotReady, w.now()-tc.checkedMsAgo)
			}
			if tc.change != nil {
				ctx = tc.change(ctx, w)
			}
			n, err := w.SweepSenders(ctx)
			require.NoError(t, err)
			assert.Equal(t, tc.looked, n)
			assert.Equal(t, tc.state, sendersState(ctx, t, w))
		})
	}

	t.Run("a domain that stopped passing is found, and a log line of no answer names no domain", func(t *testing.T) {
		t.Parallel()
		w, ctx := newSendersWorld(t)
		sendersKnow(ctx, t, w, SenderReady, w.now()-reportsDay)
		w.zone.fail(sendersDomain, errSendersZone)
		_, err := w.SweepSenders(ctx)
		require.NoError(t, err)
		lines := w.logs.FilterMessage("sender_not_looked_up").All()
		require.Len(t, lines, 1)
		assert.NotContains(t, lines[0].ContextMap()["error"], sendersDomain)

		w.zone.set(sendersDomain)
		n, err := w.SweepSenders(ctx)
		require.NoError(t, err)
		assert.Equal(t, 1, n)
		assert.Len(t, w.events.of("sender.not_ready"), 1)
	})
}
