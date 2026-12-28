package connection

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/pkg/secretcrypto"
)

// changing is one setting in a list of changes, with its values as text. Both are empty where neither is said.
type changing struct{ field, was, now string }

func changingOf(changes []identity.AuditChange) []changing {
	var all []changing
	for _, c := range changes {
		all = append(all, changing{c.Field, string(c.Was), string(c.Now)})
	}
	return all
}

// changingIn is the list of changes in the details of an audit line.
func changingIn(t *testing.T, line identity.AuditEvent) []changing {
	t.Helper()
	var details struct {
		Changes []struct {
			Field string          `json:"field"`
			Was   json.RawMessage `json:"was"`
			Now   json.RawMessage `json:"now"`
		} `json:"changes"`
	}
	require.NoError(t, json.Unmarshal(line.Details, &details))
	var all []changing
	for _, c := range details.Changes {
		all = append(all, changing{c.Field, string(c.Was), string(c.Now)})
	}
	return all
}

func changingState(state string) func(*identity.SignInConnection) {
	return func(row *identity.SignInConnection) { row.State = state }
}

func changingSecret(t *testing.T, secret string) func(*identity.SignInConnection) {
	t.Helper()
	sealed, err := secretcrypto.Encrypt(secret, savingKey)
	require.NoError(t, err)
	return func(row *identity.SignInConnection) { row.SecretEncrypted = []byte(sealed) }
}

func TestChangesFrom(t *testing.T) {
	t.Parallel()
	s := &Service{deps: Deps{SecretKey: savingKey}}
	oidc := func(change func(*OIDCSettings)) func(*identity.SignInConnection) {
		return func(row *identity.SignInConnection) {
			settings, err := savingOIDC(change).row()
			require.NoError(t, err)
			row.Settings = settings
		}
	}
	saml := func(set SAMLSettings) func(*identity.SignInConnection) {
		return savingSet(t, ProtocolSAML, Settings{SAML: &set})
	}
	noted := func(row *identity.SignInConnection) {
		set, err := readSettings(*row)
		require.NoError(t, err)
		set.Health, set.Provider = Health{Why: "no_answer", SinceMs: 5}, Provider{ID: "somebody", SinceMs: 7}
		row.Settings, err = set.row()
		require.NoError(t, err)
		row.Version, row.LastUsedAtMs, row.TriedAtMs, row.TriedBy = row.Version+1, 9, 9, "alice"
	}
	const issuer = `"` + savingIssuer + `"`

	for _, tc := range []struct {
		name string
		was  []func(*identity.SignInConnection) // Before the change, as one that is on.
		none bool                               // There was none.
		now  []func(*identity.SignInConnection)
		what string
		want []changing
	}{
		{name: "nothing", what: whatTurnedOn},
		{name: "what the server notes beside the settings", now: []func(*identity.SignInConnection){noted}, what: whatTurnedOn},
		{
			name: "a first draft", none: true, what: whatDraftMade,
			now: []func(*identity.SignInConnection){changingState(StateDraft), savingFor(savingDomain), func(row *identity.SignInConnection) { row.TrierUserID = "bob" }},
			want: []changing{
				{"client_secret", "", ""},
				{"domain_id", "", `"` + savingDomain + `"`},
				{"makes_accounts", "", "false"},
				{"name", "", `"Acme sign-in"`},
				{"oidc.address_claim", "", `"email"`},
				{"oidc.client_id", "", `"acme-client"`},
				{"oidc.issuer", "", issuer},
				{"state", "", `"draft"`},
				{"trier_user_id", "", `"bob"`},
			},
		},
		{
			name: "a draft beside the one that is on", what: whatDraftMade,
			now:  []func(*identity.SignInConnection){changingState(StateDraft), savingCalled("Acme")},
			want: []changing{{"name", `"Acme sign-in"`, `"Acme"`}, {"state", "", `"draft"`}},
		},
		{
			name: "one that was off is a draft again", was: []func(*identity.SignInConnection){changingState(StateOff)}, what: whatDraftChanged,
			now:  []func(*identity.SignInConnection){changingState(StateDraft), func(row *identity.SignInConnection) { row.MakesAccounts = true }},
			want: []changing{{"makes_accounts", "false", "true"}, {"state", `"off"`, `"draft"`}},
		},
		{
			name: "turned off", now: []func(*identity.SignInConnection){changingState(StateOff)}, what: whatTurnedOff,
			want: []changing{{"state", `"on"`, `"off"`}},
		},
		{
			name: "every setting of the provider", what: whatTurnedOn,
			was: []func(*identity.SignInConnection){oidc(func(o *OIDCSettings) { o.MustMatch = map[string]string{"org": "acme"} })},
			now: []func(*identity.SignInConnection){oidc(func(o *OIDCSettings) {
				o.Issuer, o.ClientID, o.AddressClaim = "https://new.acme.example", "new", "upn"
				o.MustMatch = map[string]string{"org": "acme", "b": "<2>"}
			})},
			want: []changing{
				{"oidc.address_claim", `"email"`, `"upn"`},
				{"oidc.client_id", `"acme-client"`, `"new"`},
				{"oidc.issuer", issuer, `"https://new.acme.example"`},
				{"oidc.must_match", `{"org":"acme"}`, "{\"b\":\"\\u003c2\\u003e\",\"org\":\"acme\"}"},
			},
		},
		{
			name: "the claim for the address said and left out is the same", what: whatTurnedOn,
			now: []func(*identity.SignInConnection){oidc(func(o *OIDCSettings) { o.AddressClaim = "email" })},
		},
		{
			name: "the claims to match, given up", what: whatTurnedOn,
			was:  []func(*identity.SignInConnection){oidc(func(o *OIDCSettings) { o.MustMatch = map[string]string{"org": "acme"} })},
			want: []changing{{"oidc.must_match", `{"org":"acme"}`, ""}},
		},
		{
			name: "another secret", now: []func(*identity.SignInConnection){changingSecret(t, "another")}, what: whatDraftChanged,
			want: []changing{{"client_secret", "", ""}},
		},
		{name: "the same secret, encrypted again", now: []func(*identity.SignInConnection){changingSecret(t, savingSecret)}, what: whatDraftChanged},
		{
			name: "another protocol", now: []func(*identity.SignInConnection){saml(SAMLSettings{MetadataXML: "<a/>"})}, what: whatDraftChanged,
			want: []changing{
				{"client_secret", "", ""},
				{"oidc.address_claim", `"email"`, ""},
				{"oidc.client_id", `"acme-client"`, ""},
				{"oidc.issuer", issuer, ""},
				{"saml.metadata_xml", "", ""},
			},
		},
		{
			name: "metadata that was pasted, from an address now", what: whatDraftChanged,
			was: []func(*identity.SignInConnection){saml(SAMLSettings{MetadataXML: "<a/>"})},
			now: []func(*identity.SignInConnection){saml(SAMLSettings{MetadataXML: "<a/>", MetadataURL: "https://signin.acme.example/meta"})},
			want: []changing{
				{"saml.metadata_url", "", `"https://signin.acme.example/meta"`}, {"saml.metadata_xml", "", ""},
			},
		},
		{
			name: "metadata that changed at its address", what: whatDraftChanged,
			was: []func(*identity.SignInConnection){saml(SAMLSettings{MetadataXML: "<a/>", MetadataURL: "https://signin.acme.example/meta"})},
			now: []func(*identity.SignInConnection){saml(SAMLSettings{MetadataXML: "<b/>", MetadataURL: "https://signin.acme.example/meta", ReadAtMs: 9})},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var was *identity.SignInConnection
			if !tc.none {
				row := savingRow(t, StateOn, tc.was...)
				was = &row
			}
			changes, err := s.changesFrom(was, savingRow(t, StateOn, tc.now...), tc.what)
			require.NoError(t, err)
			assert.Equal(t, tc.want, changingOf(changes))
		})
	}

	t.Run("one that cannot be read", func(t *testing.T) {
		t.Parallel()
		whole := savingRow(t, StateOn)
		broken := savingRow(t, StateOn, func(row *identity.SignInConnection) { row.Settings = json.RawMessage(`{}`) })
		_, err := s.changesFrom(&broken, whole, whatTurnedOn)
		require.ErrorContains(t, err, broken.ID)
		_, err = s.changesFrom(&whole, broken, whatTurnedOn)
		require.ErrorContains(t, err, broken.ID)
		sealed := savingRow(t, StateOn, func(row *identity.SignInConnection) { row.SecretEncrypted = []byte("nothing of ours") })
		_, err = s.changesFrom(&sealed, whole, whatTurnedOn)
		require.ErrorContains(t, err, "cannot be decrypted")
	})
}

// TestTheListSaysWhatASaveChanged goes through the life of a connection and reads each line of it.
func TestTheListSaysWhatASaveChanged(t *testing.T) {
	t.Parallel()
	b, ctx := newSavingBench(t)
	last := func() []changing {
		t.Helper()
		lines := b.lines(ctx, t, "connection_changed")
		require.NotEmpty(t, lines)
		for _, line := range lines {
			assert.NotContains(t, string(line.Details), savingSecret)
			assert.NotContains(t, string(line.Details), "another secret")
		}
		return changingIn(t, lines[0])
	}

	on := b.put(ctx, t, StateOn, savingFor(savingDomain))
	draft, err := b.Save(ctx, savingBack(t, on, savingNamed("Acme"), func(in *Saving) { in.Secret = "another secret" }))
	require.NoError(t, err)
	require.NotEqual(t, on.ID, draft.ID)
	assert.Equal(t, []changing{{"client_secret", "", ""}, {"name", `"Acme sign-in"`, `"Acme"`}, {"state", "", `"draft"`}}, last())

	draft, err = b.Save(ctx, savingBack(t, b.row(ctx, t, draft.ID), func(in *Saving) { in.MakesAccounts = true }))
	require.NoError(t, err)
	assert.Equal(t, []changing{{"makes_accounts", "false", "true"}}, last(), "against the draft, and not the one that is on")

	_, err = b.Save(ctx, savingBack(t, on, savingState(StateOff)))
	require.NoError(t, err)
	assert.Equal(t, []changing{{"state", `"on"`, `"off"`}}, last())

	require.NoError(t, b.Remove(ctx, b.acme, draft.ID))
	assert.Equal(t, []changing{
		{"domain_id", `"` + savingDomain + `"`, ""}, {"makes_accounts", "true", ""}, {"name", `"Acme"`, ""}, {"state", `"draft"`, ""},
	}, last(), "what its settings were stands in the lines before")
}

func TestOneThatCannotBeReadIsRemoved(t *testing.T) {
	t.Parallel()
	b, ctx := newSavingBench(t)
	row := b.put(ctx, t, StateDraft, func(row *identity.SignInConnection) {
		row.Settings, row.SecretEncrypted = json.RawMessage(`{}`), []byte("nothing of ours")
	})
	require.NoError(t, b.Remove(ctx, b.acme, row.ID))
	assert.Empty(t, b.rows(ctx, t))
	lines := b.lines(ctx, t, "connection_changed")
	require.Len(t, lines, 1)
	assert.Equal(t, []changing{{"makes_accounts", "false", ""}, {"name", `"Acme sign-in"`, ""}, {"state", `"draft"`, ""}}, changingIn(t, lines[0]))
}
