package words

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// lookEvents stands for the area that keeps the audit list. It keeps the lines of a transaction once that is over, so
// a change that is undone leaves none.
type lookEvents struct {
	identity.Events
	fails error
	lines []identity.AuditEvent
}

func (e *lookEvents) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	if e.fails != nil {
		return e.fails
	}
	if !store.Inside(ctx) {
		return errors.New("an audit line was written outside the transaction of its change")
	}
	store.After(ctx, func(context.Context) { e.lines = append(e.lines, lines...) })
	return nil
}

// lookBench is a Service that knows looks, on the real database, in a project that lets marks come from one host.
type lookBench struct {
	*Service
	project string
	nowMs   atomic.Int64
	audit   *lookEvents
}

const lookMark = "https://cdn.example.com/acme.png"

// newLookBench makes one. change is what a test needs of the connections, as storetest.New takes it.
func newLookBench(t *testing.T, change ...func(*pgxpool.Config)) (*lookBench, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t, change...)
	b := &lookBench{project: identity.ProjectOf(ctx).ID, audit: &lookEvents{}}
	b.Service = New(Deps{
		DB: db, Looks: store.NewTenantLooks(db), Words: store.NewMessageWords(db), Languages: store.NewAccountLanguages(db),
		Library: &Library{phrases: map[string]map[string]string{"en": {}, "pt": {}}}, Events: b.audit,
	})
	b.nowMs.Store(1000)
	b.now = b.nowMs.Load
	return b, lookFor(ctx, identity.ProjectLook{Name: "Example", LogoHosts: []string{"cdn.example.com"}})
}

// lookFor returns ctx for the same project with another look.
func lookFor(ctx context.Context, l identity.ProjectLook) context.Context {
	project := identity.ProjectOf(ctx)
	project.Look = l
	return identity.WithProject(ctx, project)
}

// lookBy returns ctx for a call of a person of the company or of the product's staff.
func lookBy(ctx context.Context, userID string, staff bool) context.Context {
	return identity.WithCaller(ctx, identity.Caller{UserID: userID, Staff: staff})
}

// company adds a company with the domains it verified, and returns its id.
func (b *lookBench) company(ctx context.Context, t *testing.T, name, status string, domains ...string) string {
	t.Helper()
	id := identity.NewID()
	_, err := b.db.Exec(ctx, `
		INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms) VALUES ($1, $2, $3, $4, 1, 1)`,
		id, b.project, name, status)
	require.NoError(t, err)
	for i, domain := range domains {
		_, err := b.db.Exec(ctx, `
			INSERT INTO domains (id, project_id, tenant_id, domain, verification_method, status, verified_at_ms, created_at_ms, updated_at_ms)
			VALUES ($1, $2, $3, $4, 'dns_txt', 'verified', $5, 1, 1)`,
			identity.NewID(), b.project, id, domain, i+1)
		require.NoError(t, err)
	}
	return id
}

// keep writes a look as an older version of this service might have, without a check.
func (b *lookBench) keep(ctx context.Context, t *testing.T, tenantID, logoURL, help, language string) {
	t.Helper()
	saved, err := b.looks.Save(ctx, identity.TenantLook{
		ProjectID: b.project, TenantID: tenantID, LogoURL: logoURL, Help: help, Language: language, UpdatedBy: "alice", UpdatedAtMs: 1,
	})
	require.NoError(t, err)
	require.NotNil(t, saved)
}

// row returns what is kept of a company, or nil where it never saved a look.
func (b *lookBench) row(ctx context.Context, t *testing.T, tenantID string) *identity.ShownTenant {
	t.Helper()
	rows, err := b.looks.Shown(ctx, b.project, []string{tenantID})
	require.NoError(t, err)
	require.Len(t, rows, 1)
	if rows[0].Version == 0 {
		return nil
	}
	return &rows[0]
}

func TestLookOfAProject(t *testing.T) {
	t.Parallel()
	b, ctx := newLookBench(t)
	set := identity.ProjectLook{
		Source: "project", Name: "Example", LogoURL: "https://cdn.example.com/mark.png", LogoHosts: []string{"cdn.example.com"},
		Color: "#1a73e8", Support: "help@example.com", TermsURL: "https://example.com/terms",
		PrivacyURL: "https://example.com/privacy", SenderName: "Example", LinkBase: "https://example.com", DefaultLanguage: "es",
	}
	want := identity.Look{
		Name: "Example", LogoURL: "https://cdn.example.com/mark.png", Color: "#1a73e8", Support: "help@example.com",
		TermsURL: "https://example.com/terms", PrivacyURL: "https://example.com/privacy", Languages: []string{"es", "de", "en", "pt"},
	}
	_, err := b.words.Save(ctx, identity.Words{
		ProjectID: b.project, Kind: "sign_in_code", Language: "de", Subject: "Hallo", Body: "{code}", UpdatedBy: "alice", UpdatedAtMs: 1,
	})
	require.NoError(t, err)
	acme := b.company(ctx, t, "Acme", "claimed", "acme.example")
	b.keep(ctx, t, acme, lookMark, "Ask Alice", "de")
	other, theirs := storetest.Project(t, b.db), identity.NewID()
	_, err = b.db.Exec(other, `
		INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms) VALUES ($1, $2, 'Theirs', 'claimed', 1, 1)`,
		theirs, identity.ProjectOf(other).ID)
	require.NoError(t, err)

	for name, tenantID := range map[string]string{
		"the project alone":            "",
		"a suspended company":          b.company(ctx, t, "Beta", "suspended"),
		"a company nobody has claimed": b.company(ctx, t, "Latent", "latent"),
		"a company that is not there":  "nothing",
		"a company of another project": theirs,
	} {
		t.Run(name, func(t *testing.T) {
			got, err := b.Look(lookFor(ctx, set), tenantID)
			require.NoError(t, err)
			assert.Equal(t, want, got)
		})
	}
	t.Run("a company with people in it", func(t *testing.T) {
		got, err := b.Look(lookFor(ctx, set), acme)
		require.NoError(t, err)
		require.NotNil(t, got.Tenant)
		assert.Equal(t, identity.ShownTenant{
			TenantID: acme, Name: "Acme", Domain: "acme.example", LogoURL: lookMark, Help: "Ask Alice", Language: "de",
			Version: 1, UpdatedAtMs: 1, Live: true,
		}, *got.Tenant)
		got.Tenant = nil
		assert.Equal(t, want, got)
	})
	t.Run("an empty look", func(t *testing.T) {
		got, err := b.Look(lookFor(ctx, identity.ProjectLook{}), "")
		require.NoError(t, err)
		assert.Equal(t, identity.Look{Languages: []string{"en", "de", "pt"}}, got, "nothing is made up for it")
	})
	t.Run("a mark on a host that is not named", func(t *testing.T) {
		moved := set
		moved.LogoHosts = []string{"img.example.com"}
		got, err := b.Look(lookFor(ctx, moved), acme)
		require.NoError(t, err)
		assert.Empty(t, got.LogoURL)
		assert.Empty(t, got.Tenant.LogoURL)
	})
	t.Run("the database fails", func(t *testing.T) {
		stopped, stop := context.WithCancel(ctx)
		stop()
		_, err := b.Look(stopped, acme)
		require.ErrorIs(t, err, context.Canceled)
	})
}

func TestShownCompanies(t *testing.T) {
	t.Parallel()
	b, ctx := newLookBench(t)
	acme := b.company(ctx, t, "Acme", "claimed", "acme.example")
	b.keep(ctx, t, acme, lookMark, "Ask Alice", "de")
	namesake := b.company(ctx, t, "Acme", "claimed", "acme.test")
	suspended := b.company(ctx, t, "Beta", "suspended")
	old := b.company(ctx, t, "Old\u202e\nname ", "claimed")
	b.keep(ctx, t, old, "https://cdn.example.net/old.png", "https://example.net/pay", "")
	long := b.company(ctx, t, strings.Repeat("a", identity.MostTenantName+1), "claimed")

	shown, err := b.Shown(ctx, acme, namesake, suspended, old, long, "nothing", acme)
	require.NoError(t, err)
	assert.Equal(t, map[string]identity.ShownTenant{
		acme: {
			TenantID: acme, Name: "Acme", Domain: "acme.example", LogoURL: lookMark, Help: "Ask Alice", Language: "de",
			Version: 1, UpdatedAtMs: 1, Live: true,
		},
		namesake:  {TenantID: namesake, Name: "Acme", Domain: "acme.test", Live: true},
		suspended: {TenantID: suspended, Name: "Beta"},
		old:       {TenantID: old, Name: "Old name", Version: 1, UpdatedAtMs: 1, Live: true},
		long:      {TenantID: long, Name: strings.Repeat("a", identity.MostTenantName-1) + "…", Live: true},
	}, shown)

	t.Run("a host that is named no longer", func(t *testing.T) {
		shown, err := b.Shown(lookFor(ctx, identity.ProjectLook{}), acme)
		require.NoError(t, err)
		assert.Empty(t, shown[acme].LogoURL)
		assert.Equal(t, "Ask Alice", shown[acme].Help)
		assert.Equal(t, lookMark, b.row(ctx, t, acme).LogoURL, "the row keeps it")
	})
	t.Run("no ids", func(t *testing.T) {
		shown, err := b.Shown(t.Context())
		require.NoError(t, err, "nothing is read, as no project is known")
		assert.Empty(t, shown)
		assert.NotNil(t, shown)
	})
	t.Run("the database fails", func(t *testing.T) {
		stopped, stop := context.WithCancel(ctx)
		stop()
		_, err := b.Shown(stopped, acme)
		require.ErrorIs(t, err, context.Canceled)
	})
}

func TestSetTenantLook(t *testing.T) {
	t.Parallel()
	b, ctx := newLookBench(t)
	ctx = lookBy(ctx, "alice", false)
	acme := b.company(ctx, t, "Acme", "claimed", "acme.example")
	lookOfAcme := func(version int64) identity.TenantLook {
		return identity.TenantLook{LogoURL: lookMark, Help: "IT desk, extension 200", Language: "PT_br", Version: version}
	}

	t.Run("the first save", func(t *testing.T) {
		asked := lookOfAcme(0)
		asked.ProjectID, asked.TenantID, asked.UpdatedBy, asked.UpdatedAtMs = "another", "another", "bob", 7
		got, err := b.SetTenantLook(ctx, acme, asked)
		require.NoError(t, err)
		assert.Equal(t, identity.ShownTenant{
			TenantID: acme, Name: "Acme", Domain: "acme.example", LogoURL: lookMark, Help: "IT desk, extension 200",
			Language: "pt-BR", Version: 1, UpdatedAtMs: 1000, Live: true,
		}, got)
		var by string
		require.NoError(t, b.db.QueryRow(ctx, `SELECT updated_by FROM tenant_looks WHERE project_id = $1 AND tenant_id = $2`,
			b.project, acme).Scan(&by))
		assert.Equal(t, "alice", by)
	})
	require.NotNil(t, b.row(ctx, t, acme))

	t.Run("the same again writes nothing", func(t *testing.T) {
		b.nowMs.Store(2000)
		for _, version := range []int64{0, 1} {
			got, err := b.SetTenantLook(ctx, acme, lookOfAcme(version))
			require.NoError(t, err)
			assert.Equal(t, int64(1), got.Version)
			assert.Equal(t, int64(1000), got.UpdatedAtMs)
		}
		assert.Len(t, b.audit.lines, 1)
	})
	t.Run("over the version that was read", func(t *testing.T) {
		next := lookOfAcme(1)
		next.Help = "Ask Bob"
		got, err := b.SetTenantLook(ctx, acme, next)
		require.NoError(t, err)
		assert.Equal(t, int64(2), got.Version)
		assert.Equal(t, "Ask Bob", got.Help)
	})

	before := b.row(ctx, t, acme)
	for name, c := range map[string]struct {
		change func(*identity.TenantLook)
		code   connect.Code
		reason refusal.Reason
	}{
		"as the first where one is there":  {func(l *identity.TenantLook) { l.Version = 0 }, connect.CodeAborted, refusal.LookChangedSince},
		"over an older version":            {func(l *identity.TenantLook) { l.Version = 1 }, connect.CodeAborted, refusal.LookChangedSince},
		"over a version that is not there": {func(l *identity.TenantLook) { l.Version = 3 }, connect.CodeAborted, refusal.LookChangedSince},
		"a mark on another host":           {func(l *identity.TenantLook) { l.LogoURL = "https://example.net/a.png" }, connect.CodeInvalidArgument, refusal.LookMarkHost},
		"a mark without https":             {func(l *identity.TenantLook) { l.LogoURL = "http://cdn.example.com/a.png" }, connect.CodeInvalidArgument, refusal.LookMarkHost},
		"help with the address of a page":  {func(l *identity.TenantLook) { l.Help = "example.net" }, connect.CodeInvalidArgument, refusal.TypedAddress},
		"help with an address":             {func(l *identity.TenantLook) { l.Help = "it@acme.example" }, connect.CodeInvalidArgument, refusal.TypedAddress},
		"help of 201 characters":           {func(l *identity.TenantLook) { l.Help = strings.Repeat("a", helpMost+1) }, connect.CodeInvalidArgument, refusal.WordsRefused},
		"help on two lines":                {func(l *identity.TenantLook) { l.Help = "Ask\nAlice" }, connect.CodeInvalidArgument, refusal.WordsRefused},
		"a language that is none":          {func(l *identity.TenantLook) { l.Language = "english" }, connect.CodeInvalidArgument, refusal.LanguageUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			l := lookOfAcme(2)
			c.change(&l)
			_, err := b.SetTenantLook(ctx, acme, l)
			lookRefused(t, err, c.code, c.reason, "")
			assert.Equal(t, before, b.row(ctx, t, acme), "nothing changed")
			assert.Len(t, b.audit.lines, 2)
		})
	}

	t.Run("help of 200 characters", func(t *testing.T) {
		l := lookOfAcme(2)
		l.Help = strings.Repeat("é", helpMost)
		got, err := b.SetTenantLook(ctx, acme, l)
		require.NoError(t, err)
		assert.Equal(t, l.Help, got.Help)
	})
	t.Run("everything empty clears it", func(t *testing.T) {
		got, err := b.SetTenantLook(ctx, acme, identity.TenantLook{Version: 3})
		require.NoError(t, err)
		assert.Equal(t, identity.ShownTenant{
			TenantID: acme, Name: "Acme", Domain: "acme.example", Version: 4, UpdatedAtMs: 2000, Live: true,
		}, got)
	})
	t.Run("the audit list", func(t *testing.T) {
		require.Len(t, b.audit.lines, 4)
		for i, details := range []string{
			`{"changed":["logo_url","help","language"],"version":1}`,
			`{"changed":["help"],"version":2}`,
			`{"changed":["help"],"version":3}`,
			`{"changed":["logo_url","help","language"],"version":4}`,
		} {
			assert.Equal(t, identity.AuditEvent{
				EventType: "look_changed", TenantID: acme, Target: acme, Success: true, Details: json.RawMessage(details),
			}, b.audit.lines[i])
		}
	})
	t.Run("a company that is not there", func(t *testing.T) {
		_, err := b.SetTenantLook(ctx, "nothing", lookOfAcme(0))
		lookRefused(t, err, connect.CodeNotFound, refusal.TenantUnknown, "")
	})
	t.Run("the audit line cannot be written", func(t *testing.T) {
		b.audit.fails = errors.New("the list is full")
		defer func() { b.audit.fails = nil }()
		_, err := b.SetTenantLook(ctx, acme, lookOfAcme(4))
		require.ErrorIs(t, err, b.audit.fails)
		assert.Equal(t, int64(4), b.row(ctx, t, acme).Version, "the look is undone with it")
	})
	t.Run("the database fails", func(t *testing.T) {
		stopped, stop := context.WithCancel(ctx)
		stop()
		_, err := b.SetTenantLook(stopped, acme, lookOfAcme(4))
		require.ErrorIs(t, err, context.Canceled)
	})
}

func TestStaffOnlyClearACompanysLook(t *testing.T) {
	t.Parallel()
	b, ctx := newLookBench(t)
	acme := b.company(ctx, t, "Acme", "claimed")
	b.keep(ctx, t, acme, lookMark, "Ask Alice", "de")
	before := b.row(ctx, t, acme)
	staff := lookBy(ctx, "steve", true)

	for name, l := range map[string]identity.TenantLook{
		"a mark":                {LogoURL: lookMark, Version: 1},
		"help":                  {Help: "Ask Bob", Version: 1},
		"a language":            {Language: "de", Version: 1},
		"what is there already": {LogoURL: lookMark, Help: "Ask Alice", Language: "de", Version: 1},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := b.SetTenantLook(staff, acme, l)
			lookRefused(t, err, connect.CodePermissionDenied, refusal.LookStaffClearsOnly, "")
			assert.Equal(t, before, b.row(ctx, t, acme), "nothing changed")
			assert.Empty(t, b.audit.lines)
		})
	}

	got, err := b.SetTenantLook(staff, acme, identity.TenantLook{Version: 1})
	require.NoError(t, err)
	assert.Equal(t, identity.ShownTenant{TenantID: acme, Name: "Acme", Version: 2, UpdatedAtMs: 1000, Live: true}, got)
	cleared := []identity.AuditEvent{
		{
			EventType: "look_changed", TenantID: acme, Target: acme, Success: true,
			Details: json.RawMessage(`{"changed":["logo_url","help","language"],"version":2}`),
		},
		{
			EventType: "staff_change", TenantID: acme, Target: acme, Success: true,
			Details: json.RawMessage(`{"what":"look_cleared"}`),
		},
	}
	assert.Equal(t, cleared, b.audit.lines)
	assert.Contains(t, identity.AuditEventTypes, "look_changed")
	assert.Contains(t, identity.AuditEventTypes, "staff_change")
	require.NoError(t, CheckFields("staff_acted", map[string]string{"tenant": "Acme", "what": "look_cleared"}, nil),
		"the mail to the owners has a word for it")

	_, err = b.SetTenantLook(staff, acme, identity.TenantLook{Version: 2})
	require.NoError(t, err)
	assert.Equal(t, cleared, b.audit.lines, "to clear what is empty tells nobody anything")
}

func TestSpokenLanguages(t *testing.T) {
	t.Parallel()
	shipped := []string{"en", "de", "pt"}
	for name, c := range map[string]struct {
		def  string
		own  []string
		want []string
	}{
		"a default that ships":              {"pt", nil, []string{"pt", "en", "de"}},
		"a default nobody has words in":     {"es", nil, []string{"es", "en", "de", "pt"}},
		"words of their own":                {"en", []string{"pt-BR", "fr"}, []string{"en", "fr", "pt-BR", "de", "pt"}},
		"words of their own in all of them": {"de", []string{"pt", "en", "de"}, []string{"de", "en", "pt"}},
		"no default":                        {"", []string{"fr"}, []string{"en", "fr", "de", "pt"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			own := slices.Clone(c.own)
			assert.Equal(t, c.want, spokenOf(c.def, own, shipped))
			assert.Equal(t, c.own, own, "what it was given stays as it is")
		})
	}
	assert.Equal(t, []string{"en"}, spokenOf("", nil, nil))
}

func TestMarkAllowed(t *testing.T) {
	t.Parallel()
	hosts := []string{"img.example.com", "cdn.example.com"}
	for address, want := range map[string]bool{
		"":                                 true,
		"https://cdn.example.com/mark.png": true,
		"https://img.example.com/mark.png?size=2":       true,
		"https://cdn.example.com":                       true,
		"https://CDN.Example.com/mark.png":              true,
		"https://a.cdn.example.com/mark.png":            false,
		"https://example.com/mark.png":                  false,
		"https://cdn.example.com.example.net/mark.png":  false,
		"https://cdn.example.com./mark.png":             false,
		"https://cdn.example.com@example.net/mark.png":  false,
		"https://alice@cdn.example.com/mark.png":        false,
		"https://cdn.example.com:443/mark.png":          false,
		"https://cdn.example.com:/mark.png":             false,
		"http://cdn.example.com/mark.png":               false,
		"//cdn.example.com/mark.png":                    false,
		"cdn.example.com/mark.png":                      false,
		"https:cdn.example.com/mark.png":                false,
		"data:image/png;base64,AAAA":                    false,
		"javascript:alert(1)":                           false,
		`https://example.net\@cdn.example.com/mark.png`: false,
		`https://cdn.example.com\mark.png`:              false,
		"https://cdn.example.com/mark.png#top":          false,
		"https://cdn.example.com/mark.png#":             false,
		"https://cdn.example.com/a mark.png":            false,
		"https://cdn.example.com/mark.png\n":            false,
		" https://cdn.example.com/mark.png":             false,
		"https://cdn.example.com/%zz":                   false,
		"https://cdn.example.com/" + strings.Repeat("a", pageMost-len("https://cdn.example.com/")):   true,
		"https://cdn.example.com/" + strings.Repeat("a", pageMost-len("https://cdn.example.com/")+1): false,
	} {
		assert.Equal(t, want, markAllowed(hosts, address), "%.60q", address)
	}
	assert.True(t, markAllowed(nil, ""))
	assert.False(t, markAllowed(nil, "https://cdn.example.com/mark.png"))
	assert.False(t, markAllowed([]string{""}, "https:///mark.png"))
}

func TestCheckMark(t *testing.T) {
	t.Parallel()
	hosts := []string{"cdn.example.com", "img.example.com"}
	require.NoError(t, checkMark(hosts, ""))
	require.NoError(t, checkMark(nil, ""))
	require.NoError(t, checkMark(hosts, "https://img.example.com/mark.png"))

	lookRefused(t, checkMark(hosts, "https://example.net/mark.png"), connect.CodeInvalidArgument, refusal.LookMarkHost,
		"cdn.example.com, img.example.com")
	lookRefused(t, checkMark(nil, "https://cdn.example.com/mark.png"), connect.CodeInvalidArgument, refusal.LookMarkHost,
		"names no host")
}
