package connection

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/oauth"
)

// The events of a connection's health.
const (
	provingFailing = "sign_in.failing"
	provingEnding  = "sign_in.ending"
)

// provingPage is an address at which a SAML provider publishes its metadata. While that is empty, nothing answers.
type provingPage struct {
	*httptest.Server
	holds atomic.Pointer[string]
	asked atomic.Int32
}

func newProvingPage(t *testing.T, xml string) *provingPage {
	t.Helper()
	p := &provingPage{}
	p.publishes(xml)
	p.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		p.asked.Add(1)
		if text := *p.holds.Load(); text != "" {
			_, _ = w.Write([]byte(text))
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(p.Close)
	return p
}

func (p *provingPage) publishes(xml string) { p.holds.Store(&xml) }

// settings are those of a connection that reads its metadata there and holds what it read before.
func (p *provingPage) settings(xml string) Settings {
	return Settings{SAML: &SAMLSettings{MetadataXML: xml, MetadataURL: p.URL + "/metadata", ReadAtMs: 1}}
}

// provingIssuers is the outside, where a test decides when a look at a provider ends.
type provingIssuers struct {
	Issuers
	reach func() error
}

func (p provingIssuers) Reach(context.Context, string) error { return p.reach() }

// provingFared gives a connection a note of how it fares.
func provingFared(t *testing.T, h Health) func(*identity.SignInConnection) {
	t.Helper()
	return func(row *identity.SignInConnection) {
		set, err := readSettings(*row)
		require.NoError(t, err)
		set.Health = h
		row.Settings, err = set.row()
		require.NoError(t, err)
	}
}

// writes is which transaction wrote a connection last. It stays while nothing is written, not even the same again.
func (b *provingBench) writes(ctx context.Context, t *testing.T, id string) string {
	t.Helper()
	var by string
	require.NoError(t, b.db.QueryRow(ctx, `
		SELECT xmin::text FROM sign_in_connections WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, id).Scan(&by))
	return by
}

func TestJudge(t *testing.T) {
	t.Parallel()
	const now = provingNow
	for _, tc := range []struct {
		name          string
		before        Health
		why           string
		after         Health
		tell, changed bool
	}{
		{"works and worked before", Health{}, "", Health{}, false, false},
		{"works, and a certificate's end was told", Health{CertDays: 7}, "", Health{CertDays: 7}, false, false},
		{
			"credentials refused, told at once",
			Health{},
			whyCredentials,
			Health{Why: whyCredentials, SinceMs: now, ToldAtMs: now},
			true, true,
		},
		{
			"the certificate has ended, told at once",
			Health{CertDays: 1},
			whyCertificate,
			Health{Why: whyCertificate, SinceMs: now, ToldAtMs: now, CertDays: 1},
			true, true,
		},
		{
			"another provider's metadata, told at once",
			Health{},
			whyMetadata,
			Health{Why: whyMetadata, SinceMs: now, ToldAtMs: now},
			true, true,
		},
		{"unreachable, not told at first", Health{}, whyUnreachable, Health{Why: whyUnreachable, SinceMs: now}, false, true},
		{
			"unreachable for less than an hour",
			Health{Why: whyUnreachable, SinceMs: now - hourMs + 1},
			whyUnreachable,
			Health{Why: whyUnreachable, SinceMs: now - hourMs + 1},
			false, false,
		},
		{
			"unreachable for an hour",
			Health{Why: whyUnreachable, SinceMs: now - hourMs},
			whyUnreachable,
			Health{Why: whyUnreachable, SinceMs: now - hourMs, ToldAtMs: now},
			true, true,
		},
		{
			"another fault in its place",
			Health{Why: whyUnreachable, SinceMs: now - dayMs, ToldAtMs: now - dayMs + hourMs},
			whyCredentials,
			Health{Why: whyCredentials, SinceMs: now, ToldAtMs: now},
			true, true,
		},
		{
			"unreachable in the place of another",
			Health{Why: whyCredentials, Unseen: true, SinceMs: now - dayMs, ToldAtMs: now - dayMs},
			whyUnreachable,
			Health{Why: whyUnreachable, SinceMs: now},
			false, true,
		},
		{
			"the same one a day later",
			Health{Why: whyCredentials, SinceMs: now - dayMs, ToldAtMs: now - dayMs},
			whyCredentials,
			Health{Why: whyCredentials, SinceMs: now - dayMs, ToldAtMs: now - dayMs},
			false, false,
		},
		{
			"the same one a week later",
			Health{Why: whyCredentials, Unseen: true, SinceMs: now - tellAgainAfterMs, ToldAtMs: now - tellAgainAfterMs},
			whyCredentials,
			Health{Why: whyCredentials, Unseen: true, SinceMs: now - tellAgainAfterMs, ToldAtMs: now},
			true, true,
		},
		{
			"it works again",
			Health{Why: whyCredentials, Unseen: true, SinceMs: now - dayMs, ToldAtMs: now - dayMs, CertDays: 7},
			"",
			Health{CertDays: 7},
			false, true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			after, tell, changed := judge(tc.before, tc.why, now)
			assert.Equal(t, tc.after, after)
			assert.Equal(t, tc.tell, tell)
			assert.Equal(t, tc.changed, changed)

			again, tell, changed := judge(after, tc.why, now)
			assert.Equal(t, after, again)
			assert.False(t, tell, "it is told once")
			assert.False(t, changed, "there is nothing to write the second time")
		})
	}

	t.Run("it works again and breaks again", func(t *testing.T) {
		t.Parallel()
		h, tell, _ := judge(Health{}, whyCredentials, now)
		require.True(t, tell)
		h, _, _ = judge(h, "", now+1)
		h, tell, _ = judge(h, whyCredentials, now+2)
		assert.True(t, tell)
		assert.Equal(t, Health{Why: whyCredentials, SinceMs: now + 2, ToldAtMs: now + 2}, h)
	})
}

func TestCertificateWarning(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		endsIn     int64
		told       int
		step, days int
		warn       bool
	}{
		{"31 days", 31 * dayMs, 0, 0, 31, false},
		{"a moment more than 30 days", 30*dayMs + 1, 0, 0, 31, false},
		{"30 days", 30 * dayMs, 0, 30, 30, true},
		{"29 days, and told at 30", 29 * dayMs, 30, 30, 29, false},
		{"8 days, and told at 30", 8 * dayMs, 30, 30, 8, false},
		{"7 days", 7 * dayMs, 30, 7, 7, true},
		{"6 days, and told at 7", 6 * dayMs, 7, 7, 6, false},
		{"1 day", dayMs, 7, 1, 1, true},
		{"an hour, and told at 7", hourMs, 7, 1, 1, true},
		{"an hour, and told at 1", hourMs, 1, 1, 1, false},
		{"looked at first with 3 days left", 3 * dayMs, 0, 7, 3, true},
		{"and the day after", 2 * dayMs, 7, 7, 2, false},
		{"a successor with a year", 365 * dayMs, 7, 0, 365, false},
		{"a successor with 20 days", 20 * dayMs, 7, 30, 20, false},
		{"it has ended", -hourMs, 1, 0, 0, false},
		{"it ends this moment", 0, 1, 0, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			step, days, warn := certificateWarning(provingNow+tc.endsIn, provingNow, tc.told)
			assert.Equal(t, tc.step, step)
			assert.Equal(t, tc.days, days)
			assert.Equal(t, tc.warn, warn)
		})
	}
}

func TestBrokeTellsOnce(t *testing.T) {
	t.Parallel()
	b, ctx := newProvingBench(t, provingConns)
	p := newProvingProvider(t, b.clock)
	acme := func(t *testing.T, change ...func(*identity.SignInConnection)) identity.SignInConnection {
		t.Helper()
		return b.connection(ctx, t, b.company(ctx, t, identity.NewID()+".example").TenantID, p.settings(), change...)
	}

	t.Run("credentials refused twice at once tell once", func(t *testing.T) {
		conn := acme(t)
		broke := func() error {
			b.broke(ctx, conn, whyCredentials, true)
			return nil
		}
		require.NoError(t, errors.Join(provingAtOnce(broke, broke)...))
		b.broke(ctx, conn, whyCredentials, true)
		assert.Equal(t, Health{Why: whyCredentials, Unseen: true, SinceMs: provingNow, ToldAtMs: provingNow}, b.health(ctx, t, conn.ID))
		assert.Len(t, b.events.told(conn.TenantID, provingFailing), 1)
		assert.Equal(t, conn.Version, b.row(ctx, t, conn.ID).Version, "sign-ins under way go on")
	})

	t.Run("unreachable tells nobody yet", func(t *testing.T) {
		conn := acme(t)
		b.broke(ctx, conn, whyUnreachable, false)
		assert.Equal(t, Health{Why: whyUnreachable, SinceMs: provingNow}, b.health(ctx, t, conn.ID))
		assert.Empty(t, b.events.told(conn.TenantID, provingFailing))
	})

	t.Run("a sign-in meets what a look found, and where no look sees it", func(t *testing.T) {
		since := Health{Why: whyUnreachable, SinceMs: provingNow - 1}
		conn := acme(t, provingFared(t, since))
		b.broke(ctx, conn, whyUnreachable, false)
		assert.Equal(t, since, b.health(ctx, t, conn.ID))
		since.Unseen = true
		for _, unseen := range []bool{true, false} {
			b.broke(ctx, conn, whyUnreachable, unseen)
			assert.Equal(t, since, b.health(ctx, t, conn.ID))
		}
	})

	t.Run("a draft and one that is off write nothing", func(t *testing.T) {
		for _, state := range []func(*identity.SignInConnection){provingDraft(""), provingOff} {
			conn := acme(t, state)
			b.broke(ctx, conn, whyCredentials, true)
			assert.Equal(t, conn, b.row(ctx, t, conn.ID))
			assert.Empty(t, b.events.told(conn.TenantID, provingFailing))
		}
	})

	t.Run("the connection changed meanwhile", func(t *testing.T) {
		conn := acme(t)
		b.changed(ctx, t, conn.ID, func(row *identity.SignInConnection) { row.Name = "The new one" })
		b.broke(ctx, conn, whyCredentials, true)
		assert.Equal(t, Health{}, b.health(ctx, t, conn.ID))
		assert.Empty(t, b.events.told(conn.TenantID, provingFailing))
	})

	t.Run("the connection was removed meanwhile", func(t *testing.T) {
		conn := acme(t)
		_, err := b.rows.Delete(ctx, conn.ID)
		require.NoError(t, err)
		b.broke(ctx, conn, whyCredentials, true)
		assert.Empty(t, b.events.told(conn.TenantID, provingFailing))
		assert.Zero(t, b.logs.FilterMessage("connection_not_noted").Len())
	})

	t.Run("the database fails and the refusal stays", func(t *testing.T) {
		conn := acme(t)
		b.events.err = errProving
		defer func() { b.events.err = nil }()
		err := b.failedAtOIDC(ctx, conn, oauth.ErrClientRefused, true)
		provingRefused(t, err, connect.CodeUnavailable, refusal.ConnectionBroken)
		assert.Equal(t, conn, b.row(ctx, t, conn.ID), "a note that told nobody is not kept, so the next one tells")
		assert.Equal(t, 1, b.logs.FilterMessage("connection_not_noted").Len())
	})
}

func TestWorks(t *testing.T) {
	t.Parallel()
	b, ctx := newProvingBench(t)
	saml := newProvingSAML(t, provingNow)
	oidc := Settings{OIDC: &OIDCSettings{Issuer: "https://signin.acme.example", ClientID: "acme-client"}}
	for _, tc := range []struct {
		name          string
		set           Settings
		before, after Health
	}{
		{"a fault is forgotten", oidc, Health{Why: whyCredentials, Unseen: true, SinceMs: 1, ToldAtMs: 1}, Health{}},
		{
			"the certificate's step stays", saml.settings(),
			Health{Why: whyCertificate, SinceMs: 1, ToldAtMs: 1, CertDays: 7},
			Health{CertDays: 7},
		},
		{
			"metadata of another provider stays", saml.settings(),
			Health{Why: whyMetadata, SinceMs: 1, ToldAtMs: 1},
			Health{Why: whyMetadata, SinceMs: 1, ToldAtMs: 1},
		},
		{
			"metadata that is away stays", saml.settings(),
			Health{Why: whyUnreachable, SinceMs: 1},
			Health{Why: whyUnreachable, SinceMs: 1},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := b.connection(ctx, t, b.company(ctx, t, identity.NewID()+".example").TenantID, tc.set, provingFared(t, tc.before))
			b.works(ctx, conn)
			assert.Equal(t, tc.after, b.health(ctx, t, conn.ID))
			assert.Equal(t, conn.Version, b.row(ctx, t, conn.ID).Version)
			assert.Empty(t, b.events.told(conn.TenantID, provingFailing), "nobody is told that it works")
			want := 0
			if tc.before.Why != tc.after.Why {
				want = 1
			}
			assert.Len(t, b.logs.FilterMessage("connection_works_again").TakeAll(), want)
			b.logs.TakeAll()
		})
	}

	t.Run("none writes nothing", func(t *testing.T) {
		conn := b.connection(ctx, t, b.company(ctx, t, "acme.example").TenantID, oidc)
		before := b.writes(ctx, t, conn.ID)
		b.works(ctx, conn)
		assert.Equal(t, before, b.writes(ctx, t, conn.ID))
	})

	t.Run("a draft writes nothing", func(t *testing.T) {
		conn := b.connection(ctx, t, b.company(ctx, t, "beta.example").TenantID, oidc, provingDraft(""),
			provingFared(t, Health{Why: whyCredentials, SinceMs: 1}))
		b.works(ctx, conn)
		require.NoError(t, b.learnHealth(ctx, conn, func(*Settings) news {
			t.Error("nothing is judged of a connection that is not on")
			return news{}
		}))
		assert.Equal(t, conn, b.row(ctx, t, conn.ID))
	})
}

func TestTellFailing(t *testing.T) {
	t.Parallel()
	b, ctx := newProvingBench(t)
	conn := identity.SignInConnection{ID: "connection-1", TenantID: "acme"}
	for _, why := range []string{whyCredentials, whyCertificate, whyUnreachable, whyMetadata} {
		conn.TenantID = "company of " + why
		require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error { return b.tellFailing(ctx, conn, why) }))
		assert.Equal(t, []identity.Event{{Type: provingFailing, TenantID: conn.TenantID}}, b.events.told(conn.TenantID, provingFailing),
			"one event, whatever the cause")
		lines := b.logs.FilterMessage("connection_failing").All()
		b.logs.TakeAll()
		require.Len(t, lines, 1)
		assert.Equal(t, why, lines[0].ContextMap()["why"])
	}

	conn.TenantID = "acme"
	err := b.db.InTx(ctx, func(ctx context.Context) error {
		if err := b.tellFailing(ctx, conn, whyCredentials); err != nil {
			return err
		}
		return errProving
	})
	require.ErrorIs(t, err, errProving)
	assert.Empty(t, b.events.told(conn.TenantID, provingFailing), "the caller's transaction took it back")
	assert.Zero(t, b.logs.Len())

	b.events.err = errProving
	require.ErrorIs(t, b.db.InTx(ctx, func(ctx context.Context) error { return b.tellFailing(ctx, conn, whyCredentials) }), errProving)
}

func TestLookedJudged(t *testing.T) {
	t.Parallel()
	saml := func(xml string, h Health) Settings { return Settings{SAML: &SAMLSettings{MetadataXML: xml}, Health: h} }
	for _, tc := range []struct {
		name   string
		found  looked
		before Settings
		after  Settings
		want   news
	}{
		{"nothing new", looked{EndsAtMs: provingNow + 90*dayMs}, saml("old", Health{}), saml("old", Health{}), news{}},
		{
			"new metadata",
			looked{Read: &SAMLSettings{MetadataXML: "new"}, EndsAtMs: provingNow + 90*dayMs},
			saml("old", Health{CertDays: 7}), saml("new", Health{}),
			news{Changed: true},
		},
		{
			"new metadata that another look has written",
			looked{Read: &SAMLSettings{MetadataXML: "new"}, EndsAtMs: provingNow + 90*dayMs},
			saml("new", Health{}), saml("new", Health{}),
			news{},
		},
		{
			"new metadata that ends soon",
			looked{Read: &SAMLSettings{MetadataXML: "new"}, EndsAtMs: provingNow + 6*dayMs},
			saml("old", Health{}), saml("new", Health{CertDays: 7}),
			news{Changed: true, EndsInDays: 6},
		},
		{
			"away, while the certificate ends",
			looked{Why: whyUnreachable, EndsAtMs: provingNow + dayMs},
			saml("old", Health{Why: whyUnreachable, SinceMs: provingNow - hourMs, CertDays: 7}),
			saml("old", Health{Why: whyUnreachable, SinceMs: provingNow - hourMs, ToldAtMs: provingNow, CertDays: 1}),
			news{Changed: true, Failing: true, EndsInDays: 1},
		},
		{
			"the certificate ended",
			looked{Why: whyCertificate, EndsAtMs: provingNow - 1},
			saml("old", Health{CertDays: 1}), saml("old", Health{Why: whyCertificate, SinceMs: provingNow, ToldAtMs: provingNow}),
			news{Changed: true, Failing: true},
		},
		{
			"there, but it turned the credentials down",
			looked{},
			Settings{Health: Health{Why: whyCredentials, Unseen: true, SinceMs: provingNow, ToldAtMs: provingNow}},
			Settings{Health: Health{Why: whyCredentials, Unseen: true, SinceMs: provingNow, ToldAtMs: provingNow}},
			news{},
		},
		{
			"there, but it did not answer a sign-in an hour ago",
			looked{},
			Settings{Health: Health{Why: whyUnreachable, Unseen: true, SinceMs: provingNow - hourMs}},
			Settings{Health: Health{Why: whyUnreachable, Unseen: true, SinceMs: provingNow - hourMs, ToldAtMs: provingNow}},
			news{Changed: true, Failing: true},
		},
		{
			"there again",
			looked{},
			Settings{Health: Health{Why: whyUnreachable, SinceMs: provingNow - hourMs, ToldAtMs: provingNow}},
			Settings{},
			news{Changed: true},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			set := tc.before
			assert.Equal(t, tc.want, tc.found.judged(&set, provingNow))
			assert.Equal(t, tc.after, set)
		})
	}
}

func TestSweepConnections(t *testing.T) {
	t.Parallel()
	// swept looks at all of a project once, where nothing fails.
	swept := func(ctx context.Context, t *testing.T, b *provingBench) int {
		t.Helper()
		broken, err := b.SweepConnections(ctx)
		require.NoError(t, err)
		return broken
	}

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		b, ctx := newProvingBench(t)
		assert.Zero(t, swept(ctx, t, b))
	})

	t.Run("all work and nothing is written", func(t *testing.T) {
		t.Parallel()
		b, ctx := newProvingBench(t)
		tenantID, writes := b.company(ctx, t, "acme.example").TenantID, map[string]string{}
		p, page := newProvingProvider(t, b.clock), newProvingPage(t, newProvingSAML(t, provingNow).settings().SAML.MetadataXML)
		b.deps.HTTP = page.Client()
		for i, set := range []Settings{p.settings(), newProvingSAML(t, provingNow).settings(), page.settings(*page.holds.Load())} {
			id := b.connection(ctx, t, tenantID, set, provingFor([]string{"", "domain-1", "domain-2"}[i])).ID
			writes[id] = b.writes(ctx, t, id)
		}
		assert.Zero(t, swept(ctx, t, b))
		for id, before := range writes {
			assert.Equal(t, before, b.writes(ctx, t, id))
		}
		assert.Empty(t, b.events.written())
		assert.EqualValues(t, 1, page.asked.Load())
	})

	t.Run("one is away for two looks and is told once, and comes back", func(t *testing.T) {
		t.Parallel()
		b, ctx := newProvingBench(t)
		p := newProvingProvider(t, b.clock)
		conn := b.connection(ctx, t, b.company(ctx, t, "acme.example").TenantID, p.settings())
		b.connection(ctx, t, b.company(ctx, t, "beta.example").TenantID, newProvingProvider(t, b.clock).settings())
		p.away.Store(true)
		for _, told := range []int{0, 1, 1} {
			assert.Equal(t, 1, swept(ctx, t, b))
			assert.Len(t, b.events.written(), told)
			b.pass(hourMs)
		}
		assert.Equal(t, Health{Why: whyUnreachable, SinceMs: provingNow, ToldAtMs: provingNow + hourMs}, b.health(ctx, t, conn.ID))

		p.away.Store(false)
		assert.Zero(t, swept(ctx, t, b))
		assert.Equal(t, conn, b.row(ctx, t, conn.ID))
		assert.Len(t, b.events.written(), 1, "nobody is told that it works again")
	})

	t.Run("a certificate with 7 days left", func(t *testing.T) {
		t.Parallel()
		b, ctx := newProvingBench(t)
		set := Settings{SAML: &SAMLSettings{MetadataXML: provingMetadata("https://signin.acme.example/saml", provingCertificate(t, provingNow, 7))}}
		conn := b.connection(ctx, t, b.company(ctx, t, "acme.example").TenantID, set)
		for range 2 {
			assert.Zero(t, swept(ctx, t, b))
			assert.Equal(t, []identity.Event{{Type: provingEnding, TenantID: conn.TenantID, Count: 7}}, b.events.written())
			assert.Equal(t, Health{CertDays: 7}, b.health(ctx, t, conn.ID))
		}
		assert.Equal(t, conn.Version, b.row(ctx, t, conn.ID).Version)

		b.pass(7 * dayMs)
		assert.Equal(t, 1, swept(ctx, t, b))
		assert.Len(t, b.events.told(conn.TenantID, provingFailing), 1)
		assert.Equal(t, whyCertificate, b.health(ctx, t, conn.ID).Why)
	})

	t.Run("new metadata is kept and the version stays", func(t *testing.T) {
		t.Parallel()
		b, ctx := newProvingBench(t)
		p := newProvingSAML(t, provingNow)
		page := newProvingPage(t, provingMetadata(p.entityID, p.pair, provingCertificate(t, provingNow, 700)))
		b.deps.HTTP = page.Client()
		conn := b.connection(ctx, t, b.company(ctx, t, "acme.example").TenantID, page.settings(p.settings().SAML.MetadataXML))
		assert.Zero(t, swept(ctx, t, b))

		row := b.row(ctx, t, conn.ID)
		set, err := readSettings(row)
		require.NoError(t, err)
		want := page.settings(*page.holds.Load())
		want.SAML.ReadAtMs = provingNow
		assert.Equal(t, want, set)
		assert.Equal(t, conn.Version, row.Version)
		assert.Empty(t, b.events.written())
	})

	t.Run("two sweeps at once", func(t *testing.T) {
		t.Parallel()
		b, ctx := newProvingBench(t, provingConns)
		p := newProvingProvider(t, b.clock)
		p.away.Store(true)
		b.connection(ctx, t, b.company(ctx, t, "acme.example").TenantID, p.settings(),
			provingFared(t, Health{Why: whyUnreachable, SinceMs: provingNow - hourMs}))
		sweep := func() error {
			_, err := b.SweepConnections(ctx)
			return err
		}
		require.NoError(t, errors.Join(provingAtOnce(sweep, sweep)...))
		assert.Len(t, b.events.written(), 1)
	})

	t.Run("a draft and one that is off are left alone", func(t *testing.T) {
		t.Parallel()
		b, ctx := newProvingBench(t)
		p := newProvingProvider(t, b.clock)
		p.away.Store(true)
		tenantID := b.company(ctx, t, "acme.example").TenantID
		draft := b.connection(ctx, t, tenantID, p.settings(), provingDraft(""))
		off := b.connection(ctx, t, tenantID, p.settings(), provingOff)
		assert.Zero(t, swept(ctx, t, b))
		assert.Equal(t, draft, b.row(ctx, t, draft.ID))
		assert.Equal(t, off, b.row(ctx, t, off.ID))
	})

	t.Run("one that fails does not stop the next", func(t *testing.T) {
		t.Parallel()
		b, ctx := newProvingBench(t)
		p := newProvingProvider(t, b.clock)
		p.away.Store(true)
		var others []identity.SignInConnection
		for _, change := range []func(*identity.SignInConnection){
			func(row *identity.SignInConnection) { row.CreatedAtMs = 1 },
			func(row *identity.SignInConnection) {
				row.CreatedAtMs, row.Settings = 2, json.RawMessage(`{"saml": {"metadata_xml": "none"}}`)
			},
			func(row *identity.SignInConnection) { row.CreatedAtMs = 3 },
		} {
			conn := b.connection(ctx, t, b.company(ctx, t, identity.NewID()+".example").TenantID, p.settings(), change)
			if conn.CreatedAtMs != 2 {
				others = append(others, conn)
			}
		}
		broken, err := b.SweepConnections(ctx)
		require.Error(t, err)
		assert.Equal(t, 2, broken)
		for _, conn := range others {
			assert.Equal(t, whyUnreachable, b.health(ctx, t, conn.ID).Why)
		}
	})

	t.Run("credentials that were turned down stay a fault until somebody comes in", func(t *testing.T) {
		t.Parallel()
		b, ctx := newProvingBench(t)
		fared := Health{Why: whyCredentials, Unseen: true, SinceMs: provingNow, ToldAtMs: provingNow}
		conn := b.connection(ctx, t, b.company(ctx, t, "acme.example").TenantID, newProvingProvider(t, b.clock).settings(), provingFared(t, fared))
		assert.Equal(t, 1, swept(ctx, t, b))
		assert.Equal(t, conn, b.row(ctx, t, conn.ID))
		assert.Empty(t, b.events.written())

		b.pass(tellAgainAfterMs)
		assert.Equal(t, 1, swept(ctx, t, b))
		assert.Len(t, b.events.told(conn.TenantID, provingFailing), 1, "it is told again after a week")
	})

	t.Run("one that is there and swaps no code is told after an hour, and until somebody comes in", func(t *testing.T) {
		t.Parallel()
		b, ctx := newProvingBench(t)
		p := newProvingProvider(t, b.clock)
		conn := b.connection(ctx, t, b.company(ctx, t, "acme.example").TenantID, p.settings())
		signsIn := func() error {
			asked := b.asks(ctx, t, conn, "")
			_, err := b.Check(ctx, asked.Attempt, b.answers(ctx, t, asked, p, "alice@acme.example"))
			return err
		}
		p.keeps.Store(true)
		provingRefused(t, signsIn(), connect.CodeUnavailable, refusal.ConnectionBroken)
		for _, told := range []int{0, 1, 1} {
			assert.Equal(t, 1, swept(ctx, t, b))
			assert.Len(t, b.events.told(conn.TenantID, provingFailing), told)
			b.pass(hourMs)
		}
		p.keeps.Store(false)
		assert.Equal(t, 1, swept(ctx, t, b), "a look does not see that it works again")
		require.NoError(t, signsIn())
		assert.Zero(t, swept(ctx, t, b))
		assert.Equal(t, conn, b.row(ctx, t, conn.ID))
	})

	t.Run("a sweep that is stopped blames nobody", func(t *testing.T) {
		t.Parallel()
		b, ctx := newProvingBench(t)
		sweeping, stop := context.WithCancel(ctx)
		defer stop()
		b.deps.Issuers = provingIssuers{reach: func() error {
			stop()
			return oauth.ErrUnreachable
		}}
		conn := b.connection(ctx, t, b.company(ctx, t, "acme.example").TenantID, newProvingProvider(t, b.clock).settings())
		_, err := b.SweepConnections(sweeping)
		require.ErrorIs(t, err, context.Canceled)
		assert.Equal(t, conn, b.row(ctx, t, conn.ID))
	})
}

// provingNobody is the outside for a look that asks nobody.
type provingNobody struct{ t *testing.T }

func (p provingNobody) RoundTrip(*http.Request) (*http.Response, error) {
	p.t.Error("somebody was asked")
	return nil, errProving
}

func TestLook(t *testing.T) {
	t.Parallel()
	const entity = "https://signin.acme.example/saml"
	b, ctx := newProvingBench(t)

	t.Run("OpenID Connect", func(t *testing.T) {
		t.Parallel()
		p := newProvingProvider(t, b.clock)
		found, err := b.look(ctx, p.settings())
		require.NoError(t, err)
		assert.Equal(t, looked{}, found)

		p.away.Store(true)
		found, err = b.look(ctx, p.settings())
		require.NoError(t, err)
		assert.Equal(t, looked{Why: whyUnreachable}, found, "what is kept of it does not count")
	})

	old, ended := provingCertificate(t, provingNow, 20), provingCertificate(t, provingNow, -1)
	successor := provingCertificate(t, provingNow, 700)
	inUse, both := provingMetadata(entity, old), provingMetadata(entity, old, successor)
	ends := func(days int64) int64 { return provingNow + days*dayMs }
	for _, tc := range []struct {
		name, inUse, there string // there is empty for an address where nothing answers
		want               looked
		read               bool
	}{
		{"metadata the same", inUse, inUse, looked{EndsAtMs: ends(20)}, false},
		{"a new certificate beside the old", inUse, both, looked{EndsAtMs: ends(700)}, true},
		{"the old one taken out", both, provingMetadata(entity, successor), looked{EndsAtMs: ends(700)}, true},
		{"a successor of one that ended", provingMetadata(entity, ended), both, looked{EndsAtMs: ends(700)}, true},
		{
			"another entity id is not taken", inUse, provingMetadata("https://signin.beta.example/saml", successor),
			looked{Why: whyMetadata, EndsAtMs: ends(20)},
			false,
		},
		{"only one that ended is not taken", inUse, provingMetadata(entity, ended), looked{Why: whyMetadata, EndsAtMs: ends(20)}, false},
		{"what is there is no metadata", inUse, "<html>Sign in</html>", looked{Why: whyMetadata, EndsAtMs: ends(20)}, false},
		{"away while the certificate is good", inUse, "", looked{Why: whyUnreachable, EndsAtMs: ends(20)}, false},
		{"away while the certificate has ended", provingMetadata(entity, ended), "", looked{Why: whyCertificate, EndsAtMs: ends(-1)}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			page := newProvingPage(t, tc.there)
			s := New(Deps{HTTP: page.Client()})
			s.now = b.clock.Load
			set := page.settings(tc.inUse)
			if tc.read {
				tc.want.Read = &SAMLSettings{MetadataXML: tc.there, MetadataURL: set.SAML.MetadataURL, ReadAtMs: provingNow}
			}
			found, err := s.look(ctx, set)
			require.NoError(t, err)
			assert.Equal(t, tc.want, found)
			assert.Equal(t, page.settings(tc.inUse), set, "a look changes nothing")
		})
	}

	t.Run("pasted metadata asks nobody", func(t *testing.T) {
		t.Parallel()
		s := New(Deps{HTTP: &http.Client{Transport: provingNobody{t}}})
		s.now = b.clock.Load
		found, err := s.look(ctx, Settings{SAML: &SAMLSettings{MetadataXML: inUse}})
		require.NoError(t, err)
		assert.Equal(t, looked{EndsAtMs: ends(20)}, found)

		found, err = s.look(ctx, Settings{SAML: &SAMLSettings{MetadataXML: provingMetadata(entity, ended)}})
		require.NoError(t, err)
		assert.Equal(t, looked{Why: whyCertificate, EndsAtMs: ends(-1)}, found, "the only certificate has ended")
	})

	t.Run("metadata in use that cannot be read is a fault of ours", func(t *testing.T) {
		t.Parallel()
		_, err := b.look(ctx, Settings{SAML: &SAMLSettings{MetadataXML: "none"}})
		provingFault(t, err)
	})
}
