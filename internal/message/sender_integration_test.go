package message

import (
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestADomainBecomesTheSenderAndStopsBeingIt(t *testing.T) {
	t.Parallel()
	w, ctx := newSendersWorld(t)
	w.zone.set(sendersKeyName)

	sender, err := w.CheckSender(ctx, "")
	require.NoError(t, err)
	assert.Equal(t, SenderNotReady, sender.State)
	assert.Equal(t, []string{"dkim"}, sendersFailed(sender.Findings))
	assert.Equal(t, "s1._domainkey.acme.example CNAME s1.dkim.example.com", sender.Findings[2].Wanted)
	assert.Equal(t, reportsHost, sendersFrom(ctx, t, w))

	// The project publishes the record.
	w.zone.set(sendersKeyName, sendersKey)
	w.clock.Add(30_000)
	again, err := w.CheckSender(ctx, "")
	require.NoError(t, err)
	assert.Equal(t, sender, again, "within the minute it says what it said")
	assert.Equal(t, reportsHost, sendersFrom(ctx, t, w))
	w.clock.Add(30_000)
	sender, err = w.CheckSender(ctx, "")
	require.NoError(t, err)
	assert.Equal(t, SenderReady, sender.State)
	assert.Equal(t, FromProject, sender.UsedNow)
	assert.Equal(t, sendersAddress, sendersFrom(ctx, t, w))

	// The record goes, and nobody asks.
	w.zone.set(sendersKeyName)
	n, err := w.SweepSenders(ctx)
	require.NoError(t, err)
	assert.Zero(t, n, "it was looked up today")
	w.later(1)
	n, err = w.SweepSenders(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	assert.Len(t, w.events.of("sender.not_ready"), 1)
	assert.Equal(t, reportsHost, sendersFrom(ctx, t, w))

	// It is there again, and then the name servers fall silent.
	w.zone.set(sendersKeyName, sendersKey)
	w.later(1)
	n, err = w.SweepSenders(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	assert.Equal(t, sendersAddress, sendersFrom(ctx, t, w))
	w.zone.fail(sendersKeyName, errSendersZone)
	w.later(1)
	_, err = w.CheckSender(ctx, "")
	_ = reportsRefused(t, err, connect.CodeUnavailable, refusal.SenderLookupFailed)
	n, err = w.SweepSenders(ctx)
	require.NoError(t, err)
	assert.Zero(t, n)
	assert.Equal(t, sendersAddress, sendersFrom(ctx, t, w))
	assert.Len(t, w.events.of("sender.not_ready"), 1)
}

// For each record that is missing or wrong: mail leaves under the host's address for a project that chose the host's
// look, and not at all for one that did not.
func TestASenderWhoseRecordsFailIsNotUsed(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		change func(w *reportsWorld)
		failed []string
	}{
		"all four are right":      {change: func(*reportsWorld) {}},
		"the domain is not shown": {func(w *reportsWorld) { w.domains.set(sendersDomain, false) }, []string{"ownership"}},
		"no SPF":                  {func(w *reportsWorld) { w.zone.set(sendersDomain) }, []string{"spf"}},
		"two SPF records": {
			func(w *reportsWorld) { w.zone.set(sendersDomain, sendersSPF, "v=spf1 -all") }, []string{"spf"},
		},
		"an SPF that lets everybody send": {
			func(w *reportsWorld) { w.zone.set(sendersDomain, "v=spf1 include:spf.example.com +all") }, []string{"spf"},
		},
		"no DKIM": {func(w *reportsWorld) { w.zone.set(sendersKeyName) }, []string{"dkim"}},
		"another DKIM key": {
			func(w *reportsWorld) { w.zone.set(sendersKeyName, "v=DKIM1; k=rsa; p=MIGfMA0H") }, []string{"dkim"},
		},
		"an empty DKIM key": {
			func(w *reportsWorld) { w.zone.set(sendersKeyName, "v=DKIM1; k=rsa; p=") }, []string{"dkim"},
		},
		"no DMARC": {func(w *reportsWorld) { w.zone.set("_dmarc." + sendersDomain) }, []string{"dmarc"}},
		"a DMARC without a policy": {
			func(w *reportsWorld) { w.zone.set("_dmarc."+sendersDomain, "v=DMARC1; rua=mailto:dmarc@acme.example") }, []string{"dmarc"},
		},
	} {
		for _, source := range []string{"host_default", "project"} {
			t.Run(name+", in a look from "+source, func(t *testing.T) {
				t.Parallel()
				w, ctx := newSendersWorld(t)
				ctx = w.project(ctx, sendersNamed, func(look *identity.ProjectLook) { look.Source = source })
				tc.change(w)

				sender, err := w.CheckSender(ctx, "")
				require.NoError(t, err)
				assert.Equal(t, tc.failed, sendersFailed(sender.Findings))
				if len(tc.failed) == 0 {
					assert.Equal(t, SenderReady, sender.State)
					assert.Equal(t, sendersAddress, sendersFrom(ctx, t, w))
					return
				}
				assert.Equal(t, SenderNotReady, sender.State)
				if source == "host_default" {
					assert.Equal(t, FromHost, sender.UsedNow)
					assert.Equal(t, reportsHost, sendersFrom(ctx, t, w))
					return
				}
				assert.Equal(t, FromNone, sender.UsedNow)
				_, err = w.Now(ctx, "sign_in_code", identity.Told{Typed: "alice@acme.example"}, map[string]string{"code": "123456"})
				_ = reportsRefused(t, err, connect.CodeFailedPrecondition, refusal.MailNotSetUp)
				assert.Empty(t, w.relay.messages())
			})
		}
	}
}
