package connection

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/pkg/secretcrypto"
)

func TestListShowsDraftAndOn(t *testing.T) {
	t.Parallel()

	t.Run("a draft beside one that is on", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSavingBench(t)
		on := b.put(ctx, t, StateOn, func(row *identity.SignInConnection) { row.CreatedAtMs = savingNow - 1 })
		draft := b.put(ctx, t, StateDraft, savingInPlaceOf(on), savingCalled("Another name"))

		list, err := b.List(ctx, b.acme)
		require.NoError(t, err)
		require.Len(t, list, 2)
		assert.Equal(t, []string{on.ID, draft.ID}, []string{list[0].ID, list[1].ID}, "the oldest first")
		assert.Equal(t, []string{StateOn, StateDraft}, []string{list[0].State, list[1].State})
		assert.Equal(t, on.ID, list[1].ReplacesID)
		for _, shown := range list {
			assert.Equal(t, savingOrigin+"/company/"+b.acme+"/return", shown.RedirectURI)
			assert.Equal(t, savingOrigin+"/company/"+b.acme, shown.EntityID)
		}

		text, err := json.Marshal(list)
		require.NoError(t, err)
		for _, hidden := range []string{savingSecret, string(on.SecretEncrypted), string(draft.SecretEncrypted)} {
			require.NotEmpty(t, hidden)
			assert.NotContains(t, string(text), hidden)
		}
	})

	t.Run("a secret that cannot be decrypted is not asked for", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSavingBench(t)
		b.put(ctx, t, StateOn, func(row *identity.SignInConnection) { row.SecretEncrypted = []byte("no-ciphertext") })
		list, err := b.List(ctx, b.acme)
		require.NoError(t, err)
		assert.Len(t, list, 1)
	})

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSavingBench(t)
		b.put(ctx, t, StateOn)
		list, err := b.List(ctx, savingCompany(ctx, t, b.db))
		require.NoError(t, err)
		assert.Empty(t, list)
	})

	t.Run("settings that cannot be read", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSavingBench(t)
		broken := b.put(ctx, t, StateOn, func(row *identity.SignInConnection) { row.Settings = json.RawMessage(`{"health":{}}`) })
		list, err := b.List(ctx, b.acme)
		require.ErrorContains(t, err, broken.ID)
		var refused *identity.Refusal
		assert.NotErrorAs(t, err, &refused, "it is a fault of ours")
		assert.Empty(t, list)
	})
}

func TestShowGivesTheAddressesOfTheCompany(t *testing.T) {
	t.Parallel()
	row := identity.SignInConnection{
		ID: "connection-1", ProjectID: "project-1", TenantID: "acme", Name: "Acme sign-in", Protocol: ProtocolOIDC,
		SecretEncrypted: []byte("sealed"), State: StateOff, MakesAccounts: true, DomainID: savingDomain, ReplacesID: "connection-0",
		TriedAtMs: 1, TriedBy: "bob", TrierUserID: "carol", Version: 2, CreatedBy: "alice", CreatedAtMs: 3, LastUsedAtMs: 4,
	}
	set := savingOIDC(func(o *OIDCSettings) { o.MustMatch = map[string]string{"organisation": "acme"} })
	noted := set
	noted.Health, noted.Provider = Health{Why: whyUnreachable, SinceMs: 5}, Provider{ID: "https://signin.acme.example acme", SinceMs: 6}

	shown := show(row, noted, savingOrigin)
	assert.Equal(t, Shown{
		ID: "connection-1", TenantID: "acme", Name: "Acme sign-in", Protocol: ProtocolOIDC, Settings: set,
		RedirectURI: "https://signin.example.com/company/acme/return", EntityID: "https://signin.example.com/company/acme",
		State: StateOff, MakesAccounts: true, Version: 2, LastUsedAtMs: 4, DomainID: savingDomain, ReplacesID: "connection-0",
		TriedAtMs: 1, TrierUserID: "carol",
	}, shown, "all of it, and nothing the server noted")
	assert.NotZero(t, noted.Health, "what was given stays as it was")

	second := show(identity.SignInConnection{ID: "connection-2", TenantID: "acme", Protocol: ProtocolSAML}, savingSAML("<xml/>", ""), savingOrigin)
	assert.Equal(t, []string{shown.RedirectURI, shown.EntityID}, []string{second.RedirectURI, second.EntityID}, "nothing is typed again for a second one")

	of := map[string]bool{}
	for _, tenantID := range []string{"acme", "beta", "acme/return", "acme?a=b"} {
		other := show(identity.SignInConnection{TenantID: tenantID}, set, savingOrigin)
		of[other.RedirectURI], of[other.EntityID] = true, true
	}
	assert.Len(t, of, 8, "no two companies share an address")
}

func TestOpenReadsTheSecret(t *testing.T) {
	t.Parallel()
	s := New(Deps{SecretKey: savingKey})

	t.Run("with a secret", func(t *testing.T) {
		t.Parallel()
		row := savingRow(t, StateOn)
		o, err := s.open(row)
		require.NoError(t, err)
		assert.Equal(t, opened{SignInConnection: row, settings: savingOIDC(), secret: savingSecret}, o)
	})

	t.Run("with none", func(t *testing.T) {
		t.Parallel()
		row := savingRow(t, StateOn, savingSet(t, ProtocolSAML, savingSAML("<xml/>", "")))
		o, err := s.open(row)
		require.NoError(t, err)
		assert.Equal(t, opened{SignInConnection: row, settings: savingSAML("<xml/>", "")}, o)
	})

	t.Run("under another key", func(t *testing.T) {
		t.Parallel()
		row := savingRow(t, StateOn)
		other := New(Deps{SecretKey: bytes.Repeat([]byte{8}, secretcrypto.KeySize)})
		o, err := other.open(row)
		require.ErrorContains(t, err, row.ID)
		assert.Zero(t, o)
		assert.NotContains(t, err.Error(), savingSecret)
		assert.NotContains(t, err.Error(), string(row.SecretEncrypted))
		var refused *identity.Refusal
		assert.NotErrorAs(t, err, &refused, "it is a fault of ours")

		all, err := other.openAll([]identity.SignInConnection{savingRow(t, StateOff, savingSet(t, ProtocolOIDC, savingOIDC())), row})
		require.Error(t, err, "one that cannot be opened is not left out")
		assert.Nil(t, all)
	})

	t.Run("settings that cannot be read", func(t *testing.T) {
		t.Parallel()
		row := savingRow(t, StateOn)
		row.Protocol = ProtocolSAML
		_, err := s.open(row)
		require.ErrorContains(t, err, row.ID)
	})
}
