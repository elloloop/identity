//go:build e2e || load

package ways

import (
	"encoding/base64"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/identityserver"
)

func TestAJourneyMayChangeTheHost(t *testing.T) {
	t.Parallel()
	of := func(options ...Option) identityserver.Config {
		w := &World{T: t, Database: &Database{t: t, DSN: "postgres://identity.example/ways"}}
		for _, o := range options {
			o(&w.setup)
		}
		return w.settings()
	}
	usual := of()
	assert.Equal(t, "postgres://identity.example/ways", usual.PostgresDSN)
	assert.True(t, usual.WebhooksEnabled, "everything a product may choose is there to choose")

	changed := of(
		Host(func(c *identityserver.Config) { c.WebhooksEnabled = false }),
		Host(func(c *identityserver.Config) { c.PostgresMaxConns = 2 }),
	)
	want := usual
	want.WebhooksEnabled, want.PostgresMaxConns = false, 2
	assert.Equal(t, want, changed, "what a journey says counts, and nothing else is another")
}

func TestServicesOfAWorldShareTheirKeys(t *testing.T) {
	t.Parallel()
	one := hostKey("authenticators")
	assert.Equal(t, one, hostKey("authenticators"), "each service has the same")
	assert.NotEqual(t, one, hostKey("recovery codes"), "for each use another")
	key, err := base64.StdEncoding.DecodeString(one)
	require.NoError(t, err)
	assert.Len(t, key, 32)
}

func TestACertificateIsGoodByBothClocks(t *testing.T) {
	t.Parallel()
	c := certificateFor("idp.acme.example")
	assert.Equal(t, []string{"idp.acme.example"}, c.DNSNames, "it is for one name")
	start := newClock().Now()
	for says, at := range map[string]time.Time{
		"by the machine's":              time.Now(),
		"by the World's":                start,
		"after many years of a journey": start.AddDate(20, 0, 0),
	} {
		assert.True(t, c.NotBefore.Before(at) && c.NotAfter.After(at), "%s: from %s to %s", says, c.NotBefore, c.NotAfter)
	}
}

func TestTheClockStandsStill(t *testing.T) {
	t.Parallel()
	clock := newClock()
	start := clock.Now()
	assert.Equal(t, newClock().Now(), start, "every journey begins at the same moment")
	assert.Equal(t, start, clock.Now())
	clock.Pass(3 * Day)
	clock.Pass(time.Second)
	assert.Equal(t, start.Add(72*time.Hour+time.Second), clock.Now())
}

func TestTheClockRuns(t *testing.T) {
	t.Parallel()
	clock := newClock()
	clock.Runs()
	first := clock.Now()
	assert.Eventually(t, func() bool { return clock.Now().After(first) }, time.Second, time.Millisecond, "a clock that runs moves by itself")
	before := clock.Now()
	clock.Pass(Day)
	clock.Runs()
	assert.GreaterOrEqual(t, clock.Now().Sub(before), Day, "it passes a day as well, and begins only once")
}
