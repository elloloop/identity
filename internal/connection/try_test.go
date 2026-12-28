package connection

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestMayTry(t *testing.T) {
	t.Parallel()
	in := func(state string) identity.SignInConnection {
		return identity.SignInConnection{ID: "connection-1", TenantID: "acme", State: state, TrierUserID: "carol"}
	}
	place := func(userID, role, status string) *identity.TenantMembership {
		return &identity.TenantMembership{TenantID: "acme", UserID: userID, Role: role, Status: status}
	}
	owner := place("alice", identity.RoleOwner, identity.PlaceActive)
	for _, tc := range []struct {
		name  string
		conn  identity.SignInConnection
		place *identity.TenantMembership
		use   string
		may   bool
	}{
		{"one that is on, for signing in", in(StateOn), nil, identity.ProofSignIn, true},
		{"one that is on, from a session", in(StateOn), nil, identity.ProofSession, true},
		{"one that is on, for one call", in(StateOn), nil, identity.ProofOneCall, true},
		{"one that is off", in(StateOff), owner, identity.ProofSession, false},
		{"a draft for signing in", in(StateDraft), owner, identity.ProofSignIn, false},
		{"a draft for one call", in(StateDraft), owner, identity.ProofOneCall, false},
		{"a draft, by an owner", in(StateDraft), owner, identity.ProofSession, true},
		{
			"a draft, by an owner who is paused", in(StateDraft),
			place("alice", identity.RoleOwner, identity.PlacePaused), identity.ProofSession, false,
		},
		{
			"a draft, by an owner who is suspended", in(StateDraft),
			place("alice", identity.RoleOwner, identity.PlaceSuspended), identity.ProofSession, false,
		},
		{"a draft, by an admin", in(StateDraft), place("dave", identity.RoleAdmin, identity.PlaceActive), identity.ProofSession, false},
		{
			"a draft, by the member named", in(StateDraft),
			place("carol", identity.RoleMember, identity.PlaceActive), identity.ProofSession, true,
		},
		{
			"a draft, by the member named, paused", in(StateDraft),
			place("carol", identity.RoleMember, identity.PlacePaused), identity.ProofSession, false,
		},
		{"a draft, by somebody with no place", in(StateDraft), nil, identity.ProofSession, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := mayTry(tc.conn, tc.place, tc.use)
			if tc.may {
				assert.NoError(t, err)
				return
			}
			refused := provingRefusal(t, err, connect.CodeFailedPrecondition, refusal.ConnectionOnlyTried)
			assert.Equal(t, "This company sign-in is not on.", refused.Say, "it says the same for every cause")
		})
	}
}

func TestMayGoThroughReadsThePlaceOfWhoeverTries(t *testing.T) {
	t.Parallel()
	places := &provingPlaces{err: errProving}
	places.set("acme", "alice", identity.RoleOwner, identity.PlaceActive)
	s := New(Deps{Places: places})
	draft := identity.SignInConnection{TenantID: "acme", State: StateDraft}

	err := s.mayGoThrough(t.Context(), draft, "alice", identity.ProofSession)
	require.ErrorIs(t, err, errProving)
	provingFault(t, err)

	// Nobody's place is read where it does not matter, so a sign-in does not wait for that.
	require.NoError(t, s.mayGoThrough(t.Context(), identity.SignInConnection{State: StateOn}, "alice", identity.ProofSession))
	provingRefused(t, s.mayGoThrough(t.Context(), draft, "", identity.ProofSignIn), connect.CodeFailedPrecondition, refusal.ConnectionOnlyTried)

	places.err = nil
	require.NoError(t, s.mayGoThrough(t.Context(), draft, "alice", identity.ProofSession))
	draft.TenantID = "beta"
	provingRefused(t, s.mayGoThrough(t.Context(), draft, "alice", identity.ProofSession),
		connect.CodeFailedPrecondition, refusal.ConnectionOnlyTried)
}

func TestTriedAsThemselves(t *testing.T) {
	t.Parallel()
	ctx := identity.WithProject(t.Context(), identity.Project{ID: "project-1"})
	address := identity.Name{Kind: identity.KindEmail, Value: "alice@acme.example"}
	for _, tc := range []struct {
		name, holder string
		change       func(*identity.Identifier)
		theirs       bool
	}{
		{"theirs", "alice", func(*identity.Identifier) {}, true},
		{"somebody else's", "bob", func(*identity.Identifier) {}, false},
		{"nobody's", "", nil, false},
		{"theirs, offered and not taken", "alice", func(i *identity.Identifier) { i.State = identity.IdentifierOffered }, false},
		{"theirs, suspended", "alice", func(i *identity.Identifier) { i.State = identity.IdentifierSuspended }, false},
		{"theirs, only for recovery", "alice", func(i *identity.Identifier) { i.Use = identity.ForRecovery }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			accounts := &provingAccounts{}
			if tc.holder != "" {
				accounts.set(ctx, tc.holder, address.Value, tc.change)
			}
			err := New(Deps{Accounts: accounts}).triedAsThemselves(ctx, "alice", address)
			if tc.theirs {
				assert.NoError(t, err)
				return
			}
			refused := provingRefusal(t, err, connect.CodeFailedPrecondition, refusal.ConnectionNotTheirAddress)
			assert.NotContains(t, refused.Say, "bob", "it does not say whose the address is")
		})
	}

	err := New(Deps{Accounts: &provingAccounts{err: errProving}}).triedAsThemselves(ctx, "alice", address)
	require.ErrorIs(t, err, errProving)
	provingFault(t, err)
}

func TestLastingID(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "draft-1", lastingID(identity.SignInConnection{ID: "draft-1"}))
	assert.Equal(t, "on-1", lastingID(identity.SignInConnection{ID: "draft-1", ReplacesID: "on-1"}))
}

func TestTakePlace(t *testing.T) {
	t.Parallel()
	draft := identity.SignInConnection{
		ID: "draft-1", ProjectID: "project-1", TenantID: "acme", Name: "The new one", Protocol: ProtocolSAML,
		Settings: json.RawMessage(`{"saml":{"metadata_xml":"new"},"health":{}}`), State: StateDraft, MakesAccounts: true,
		DomainID: "domain-1", TrierUserID: "carol", Version: 4, CreatedBy: "bob", CreatedAtMs: 50,
	}

	first := takePlace(draft, nil, "alice", provingNow)
	want := draft
	want.State, want.TriedAtMs, want.TriedBy = StateOn, provingNow, "alice"
	assert.Equal(t, want, first, "a first one")

	on := identity.SignInConnection{
		ID: "on-1", ProjectID: "project-1", TenantID: "acme", Name: "The old one", Protocol: ProtocolOIDC,
		Settings:        json.RawMessage(`{"oidc":{"issuer":"https://signin.acme.example","client_id":"old"},"health":{"why":"credentials"}}`),
		SecretEncrypted: []byte("the old secret"), State: StateOn, DomainID: "domain-1", TriedAtMs: 7, TriedBy: "bob",
		Version: 9, CreatedBy: "dave", CreatedAtMs: 5, LastUsedAtMs: 40,
	}
	before := on
	draft.ReplacesID = on.ID
	got := takePlace(draft, &on, "alice", provingNow)
	assert.Equal(t, identity.SignInConnection{
		// What stays is what others name, and since when the company has it.
		ID: "on-1", ProjectID: "project-1", TenantID: "acme", DomainID: "domain-1", State: StateOn,
		Version: 9, CreatedBy: "dave", CreatedAtMs: 5, LastUsedAtMs: 40,
		// What goes is all that the draft holds in its place, with the old secret and how the old one fared.
		Name: "The new one", Protocol: ProtocolSAML, Settings: draft.Settings, MakesAccounts: true, TrierUserID: "carol",
		TriedAtMs: provingNow, TriedBy: "alice",
	}, got, "one that replaces, and changes from OpenID Connect to SAML")
	assert.Equal(t, before, on, "the row it was made from is as it was")

	set, err := readSettings(got)
	require.NoError(t, err)
	assert.Equal(t, Health{}, set.Health)
}

func TestTurnOn(t *testing.T) {
	t.Parallel()
	b, ctx := newProvingBench(t, provingConns)
	ctx = provingBy(ctx, "alice")
	// company makes a company with a draft, and with one that is on where the draft is to take its place.
	company := func(t *testing.T, domain string, replaces bool) (on, draft identity.SignInConnection) {
		t.Helper()
		tenantID := b.company(ctx, t, domain).TenantID
		b.places.set(tenantID, "alice", identity.RoleOwner, identity.PlaceActive)
		var replacesID string
		if replaces {
			on = b.connection(ctx, t, tenantID, Settings{OIDC: &OIDCSettings{Issuer: "https://old.example.com", ClientID: "old"}})
			replacesID = on.ID
		}
		return on, b.connection(ctx, t, tenantID,
			Settings{OIDC: &OIDCSettings{Issuer: "https://new.example.com", ClientID: "new"}}, provingDraft(replacesID))
	}
	turns := func(draft identity.SignInConnection) error {
		return b.db.InTx(ctx, func(ctx context.Context) error { return b.turnOn(ctx, draft, "alice", "") })
	}
	// told is how often a company was told that its sign-in changed, with the audit line of the last time.
	told := func(t *testing.T, tenantID string) (int, identity.AuditEvent) {
		t.Helper()
		b.events.mu.Lock()
		lines := slices.DeleteFunc(slices.Clone(b.events.lines), func(line identity.AuditEvent) bool { return line.TenantID != tenantID })
		b.events.mu.Unlock()
		n := len(b.events.told(tenantID, provingChanged))
		require.Len(t, lines, n, "each change has its line")
		if n == 0 {
			return 0, identity.AuditEvent{}
		}
		return n, lines[n-1]
	}

	t.Run("a first one", func(t *testing.T) {
		_, draft := company(t, "first.example", false)
		require.NoError(t, turns(draft))
		want := draft
		want.State, want.Version, want.TriedAtMs, want.TriedBy = StateOn, draft.Version+1, provingNow, "alice"
		on := b.row(ctx, t, draft.ID)
		want.Settings = on.Settings
		assert.Equal(t, want, on)
		set, err := readSettings(on)
		require.NoError(t, err)
		assert.Equal(t, Settings{
			OIDC:     &OIDCSettings{Issuer: "https://new.example.com", ClientID: "new"},
			Provider: Provider{ID: "https://new.example.com new", SinceMs: provingNow},
		}, set)
		n, line := told(t, draft.TenantID)
		assert.Equal(t, 1, n)
		assert.Equal(t, "connection_changed", line.EventType)
		assert.Equal(t, draft.ID, line.Target)
		assert.Contains(t, string(line.Details), "turned_on")
	})

	t.Run("one that replaces, whose id stays", func(t *testing.T) {
		on, draft := company(t, "second.example", true)
		require.NoError(t, turns(draft))
		rows, err := b.Of(ctx, on.TenantID)
		require.NoError(t, err)
		require.Len(t, rows, 1, "the draft's own row is gone")
		assert.Equal(t, on.ID, rows[0].ID)
		assert.Equal(t, StateOn, rows[0].State)
		assert.Equal(t, on.Version+1, rows[0].Version)
		assert.Empty(t, rows[0].ReplacesID)
		o, err := b.open(rows[0])
		require.NoError(t, err)
		assert.Equal(t, "new", o.settings.OIDC.ClientID)
		assert.Equal(t, provingSecretOf+"new", o.secret)
		n, line := told(t, on.TenantID)
		assert.Equal(t, 1, n)
		assert.Equal(t, on.ID, line.Target)
		var changed []string
		for _, one := range changingIn(t, line) {
			changed = append(changed, one.field)
		}
		assert.Equal(t, []string{"client_secret", "oidc.client_id", "oidc.issuer"}, changed, "against the one it replaces")
	})

	// stoppedFor checks that a draft did not turn on, that nobody was told, and that the company's rows are as they were.
	stoppedFor := func(t *testing.T, draft identity.SignInConnection, code connect.Code, reason refusal.Reason) {
		t.Helper()
		rows, err := b.Of(ctx, draft.TenantID)
		require.NoError(t, err)
		provingRefused(t, turns(draft), code, reason)
		after, err := b.Of(ctx, draft.TenantID)
		require.NoError(t, err)
		assert.Equal(t, rows, after)
		n, _ := told(t, draft.TenantID)
		assert.Zero(t, n)
	}
	stopped := func(t *testing.T, draft identity.SignInConnection) {
		t.Helper()
		stoppedFor(t, draft, connect.CodeAborted, refusal.ConnectionChanged)
	}

	for name, place := range map[string]struct{ role, status string }{
		"whoever tried it is an owner no more": {identity.RoleAdmin, identity.PlaceActive},
		"whoever tried it was suspended":       {identity.RoleOwner, identity.PlaceSuspended},
		"whoever tried it left the company":    {},
	} {
		t.Run(name, func(t *testing.T) {
			_, draft := company(t, identity.NewID()+".example", true)
			if place.role == "" {
				b.places.leaves(draft.TenantID, "alice")
			} else {
				b.places.set(draft.TenantID, "alice", place.role, place.status)
			}
			stoppedFor(t, draft, connect.CodeFailedPrecondition, refusal.ConnectionOnlyTried)
		})
	}

	t.Run("whoever tried it is an owner no more, and is the member named", func(t *testing.T) {
		_, draft := company(t, "eleventh.example", false)
		b.changed(ctx, t, draft.ID, func(row *identity.SignInConnection) { row.TrierUserID = "alice" })
		b.places.set(draft.TenantID, "alice", identity.RoleMember, identity.PlaceActive)
		require.NoError(t, turns(b.row(ctx, t, draft.ID)))
		assert.Equal(t, StateOn, b.row(ctx, t, draft.ID).State)
	})

	t.Run("the place of whoever tried it cannot be read", func(t *testing.T) {
		_, draft := company(t, "twelfth.example", false)
		b.places.err = errProving
		defer func() { b.places.err = nil }()
		err := turns(draft)
		require.ErrorIs(t, err, errProving)
		provingFault(t, err)
		assert.Equal(t, draft, b.row(ctx, t, draft.ID))
	})

	t.Run("one that is no draft, whatever its version says", func(t *testing.T) {
		on, _ := company(t, "tenth.example", true)
		stopped(t, on)
	})

	t.Run("the draft was changed", func(t *testing.T) {
		_, draft := company(t, "third.example", true)
		b.changed(ctx, t, draft.ID, func(row *identity.SignInConnection) { row.Name = "Another name" })
		stopped(t, draft)
	})

	t.Run("the draft was removed", func(t *testing.T) {
		_, draft := company(t, "fourth.example", true)
		_, err := b.rows.Delete(ctx, draft.ID)
		require.NoError(t, err)
		stopped(t, draft)
	})

	t.Run("the one to replace was turned off", func(t *testing.T) {
		on, draft := company(t, "fifth.example", true)
		b.changed(ctx, t, on.ID, provingOff)
		stopped(t, draft)
	})

	t.Run("the one to replace was removed", func(t *testing.T) {
		on, draft := company(t, "sixth.example", true)
		_, err := b.rows.Delete(ctx, on.ID)
		require.NoError(t, err)
		stopped(t, draft)
	})

	for name, replaces := range map[string]bool{"two at once": false, "two at once, of one that replaces": true} {
		t.Run(name, func(t *testing.T) {
			_, draft := company(t, identity.NewID()+".example", replaces)
			errs := provingAtOnce(func() error { return turns(draft) }, func() error { return turns(draft) })
			if errs[0] != nil {
				errs[0], errs[1] = errs[1], errs[0]
			}
			require.NoError(t, errs[0])
			provingRefused(t, errs[1], connect.CodeAborted, refusal.ConnectionChanged)
			rows, err := b.Of(ctx, draft.TenantID)
			require.NoError(t, err)
			require.Len(t, rows, 1)
			assert.Equal(t, StateOn, rows[0].State)
			n, _ := told(t, draft.TenantID)
			assert.Equal(t, 1, n)
		})
	}

	t.Run("the finishing transaction fails and all is as it was", func(t *testing.T) {
		on, draft := company(t, "seventh.example", true)
		err := b.db.InTx(ctx, func(ctx context.Context) error {
			if err := b.turnOn(ctx, draft, "alice", ""); err != nil {
				return err
			}
			return errProving
		})
		require.ErrorIs(t, err, errProving)
		assert.Equal(t, on, b.row(ctx, t, on.ID))
		assert.Equal(t, draft, b.row(ctx, t, draft.ID))
		n, _ := told(t, on.TenantID)
		assert.Zero(t, n)
	})

	t.Run("the names of whoever tried it cannot be read", func(t *testing.T) {
		_, draft := company(t, "thirteenth.example", false)
		b.accounts.err = errProving
		defer func() { b.accounts.err = nil }()
		err := turns(draft)
		require.ErrorIs(t, err, errProving)
		provingFault(t, err)
		assert.Equal(t, draft, b.row(ctx, t, draft.ID))
	})

	t.Run("the company cannot be told", func(t *testing.T) {
		_, draft := company(t, "eighth.example", false)
		b.events.err = errProving
		defer func() { b.events.err = nil }()
		require.ErrorIs(t, turns(draft), errProving)
		assert.Equal(t, draft, b.row(ctx, t, draft.ID))
	})
}

// A provider that names one person anew does so with everybody.
func TestNamesAnew(t *testing.T) {
	t.Parallel()
	ctx := identity.WithProject(t.Context(), identity.Project{ID: "project-1"})
	const own, before = "https://signin.acme.example 1", "https://signin.acme.example 0"
	for name, tt := range map[string]struct {
		has  func(a *provingAccounts)
		as   string
		anew bool
	}{
		"as they are known here": {has: func(a *provingAccounts) { a.comes(ctx, "alice", "on-1", own, 5) }, as: own},
		"as somebody else":       {has: func(a *provingAccounts) { a.comes(ctx, "alice", "on-1", own, 5) }, as: before, anew: true},
		"by their address alone": {has: func(a *provingAccounts) { a.comes(ctx, "alice", "on-1", own, 5) }, anew: true},
		"as they were known before it named them anew the last time": {
			has: func(a *provingAccounts) {
				a.comes(ctx, "alice", "on-1", own, 6)
				a.comes(ctx, "alice", "on-1", before, 5)
			},
			as: before, anew: true,
		},
		"who never came in here": {has: func(*provingAccounts) {}, as: own},
		"who came in at another connection": {
			has: func(a *provingAccounts) { a.comes(ctx, "alice", "on-2", before, 5) }, as: own,
		},
		"while somebody else is known by another id": {
			has: func(a *provingAccounts) { a.comes(ctx, "bob", "on-1", before, 5) }, as: own,
		},
		"who has an account at a provider of the project": {
			has: func(a *provingAccounts) {
				a.set(ctx, "alice", before, func(held *identity.Identifier) {
					held.Kind, held.Source, held.ProvedAtMs = identity.KindProvider, "on-1", 5
				})
			},
			as: own,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			accounts := &provingAccounts{}
			tt.has(accounts)
			anew, err := New(Deps{Names: accounts}).namesAnew(ctx, "on-1", "alice", tt.as)
			require.NoError(t, err)
			assert.Equal(t, tt.anew, anew)
		})
	}
}

// Whoever a connection named before it had its provider is known there under another id. So the time changes with the
// provider, and with nothing else.
func TestProviderSince(t *testing.T) {
	t.Parallel()
	b, ctx := newProvingBench(t, provingConns)
	ctx = provingBy(ctx, "alice")
	const now = provingNow
	from := func(issuer, client string, since Provider) Settings {
		return Settings{OIDC: &OIDCSettings{Issuer: issuer, ClientID: client}, Provider: since}
	}
	old := Provider{ID: "https://old.example.com old", SinceMs: 5}
	saml := newProvingSAML(t, now)
	for name, tt := range map[string]struct {
		on    *Settings
		draft Settings
		want  int64
	}{
		"a first one": {draft: from("https://old.example.com", "old", Provider{}), want: now},
		"the same one with other names for its groups and people": {
			on: new(from("https://old.example.com", "old", old)),
			draft: Settings{OIDC: &OIDCSettings{
				Issuer: "https://old.example.com", ClientID: "old", AddressClaim: "upn", MustMatch: map[string]string{"org": "acme"},
			}},
			want: 5,
		},
		"one that was off and is tried again": {draft: from("https://old.example.com", "old", old), want: 5},
		"another issuer": {
			on: new(from("https://old.example.com", "old", old)), draft: from("https://new.example.com", "old", Provider{}), want: now,
		},
		"another client of the same issuer": {
			on: new(from("https://old.example.com", "old", old)), draft: from("https://old.example.com", "new", Provider{}), want: now,
		},
		"another protocol": {on: new(from("https://old.example.com", "old", old)), draft: saml.settings(), want: now},
		"one that was on before anybody noted this": {
			on: new(from("https://old.example.com", "old", Provider{})), draft: from("https://old.example.com", "old", Provider{}), want: now,
		},
	} {
		t.Run(name, func(t *testing.T) {
			tenantID := b.company(ctx, t, identity.NewID()+".example").TenantID
			b.places.set(tenantID, "alice", identity.RoleOwner, identity.PlaceActive)
			id, replaces := "", ""
			if tt.on != nil {
				replaces = b.connection(ctx, t, tenantID, *tt.on).ID
				id = replaces
			}
			draft := b.connection(ctx, t, tenantID, tt.draft, provingDraft(replaces))
			if id == "" {
				id = draft.ID
			}
			require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error { return b.turnOn(ctx, draft, "alice", "") }))
			since, err := b.ProviderSince(ctx, id)
			require.NoError(t, err)
			assert.Equal(t, tt.want, since)
		})
	}

	t.Run("one that is not there", func(t *testing.T) {
		since, err := b.ProviderSince(ctx, "nothing")
		require.NoError(t, err)
		assert.Zero(t, since)
	})
}
