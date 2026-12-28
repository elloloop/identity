package connect

import (
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/connection"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

const connectionCallsIssuer = "https://signin.acme.example"

// connectionCallsRequest is a request with every field somebody may set, for a provider that speaks OpenID Connect.
func connectionCallsRequest(change ...func(*identitypb.SetSignInConnectionRequest)) *identitypb.SetSignInConnectionRequest {
	m := &identitypb.SetSignInConnectionRequest{
		Connection: &identitypb.SignInConnection{
			Id: "connection", TenantId: "acme", Name: "Acme sign-in", State: identitypb.ConnectionState_CONNECTION_STATE_ON,
			Provider: &identitypb.SignInConnection_Oidc{Oidc: &identitypb.OidcConnection{
				Issuer: connectionCallsIssuer, ClientId: "acme-client", AddressClaim: "upn", MustMatch: map[string]string{"organisation": "acme"},
			}},
			MakesAccounts: true, DomainId: "domain", TrierUserId: "bob",
		},
		ClientSecret: "a-secret-of-acme", ExpectedVersion: 7, TenantId: "acme", ClientRequestId: "one", Reason: "asked by phone",
	}
	for _, by := range change {
		by(m)
	}
	return m
}

// connectionCallsSaving is what connectionCallsRequest asks for.
func connectionCallsSaving(m *identitypb.SetSignInConnectionRequest) connection.Saving {
	return connection.Saving{
		TenantID: "acme", ID: "connection", Name: "Acme sign-in", Protocol: connection.ProtocolOIDC,
		Settings: connection.Settings{OIDC: &connection.OIDCSettings{
			Issuer: connectionCallsIssuer, ClientID: "acme-client", AddressClaim: "upn", MustMatch: map[string]string{"organisation": "acme"},
		}},
		Secret: "a-secret-of-acme", State: connection.StateOn, MakesAccounts: true, DomainID: "domain", TrierUserID: "bob",
		ExpectedVersion: 7, RequestID: "one", Request: m,
	}
}

func TestSavingOf(t *testing.T) {
	t.Parallel()

	t.Run("OpenID Connect", func(t *testing.T) {
		t.Parallel()
		m := connectionCallsRequest()
		got, err := savingOf(m)
		require.NoError(t, err)
		assert.Equal(t, connectionCallsSaving(m), got)
		assert.Same(t, m, got.Request)
	})

	t.Run("SAML", func(t *testing.T) {
		t.Parallel()
		m := connectionCallsRequest(func(m *identitypb.SetSignInConnectionRequest) {
			m.Connection.Provider = &identitypb.SignInConnection_Saml{Saml: &identitypb.SamlConnection{
				MetadataXml: "<xml/>", MetadataUrl: connectionCallsIssuer + "/metadata",
			}}
			m.ClientSecret = ""
		})
		got, err := savingOf(m)
		require.NoError(t, err)
		want := connectionCallsSaving(m)
		want.Protocol, want.Secret = connection.ProtocolSAML, ""
		want.Settings = connection.Settings{SAML: &connection.SAMLSettings{
			MetadataXML: "<xml/>", MetadataURL: connectionCallsIssuer + "/metadata",
		}}
		assert.Equal(t, want, got)
	})

	t.Run("what the server knows is not read", func(t *testing.T) {
		t.Parallel()
		m := connectionCallsRequest(func(m *identitypb.SetSignInConnectionRequest) {
			m.Connection.RedirectUri, m.Connection.EntityId = "https://example.com/return", "https://example.com"
			m.Connection.Version, m.Connection.ReplacesConnectionId = 99, "another"
			m.Connection.LastUsedAt, m.Connection.TriedAt = &timestamppb.Timestamp{Seconds: 1}, &timestamppb.Timestamp{Seconds: 2}
		})
		got, err := savingOf(m)
		require.NoError(t, err)
		assert.Equal(t, connectionCallsSaving(m), got)
	})

	t.Run("no provider goes through to be refused by Save", func(t *testing.T) {
		t.Parallel()
		got, err := savingOf(connectionCallsRequest(func(m *identitypb.SetSignInConnectionRequest) { m.Connection.Provider = nil }))
		require.NoError(t, err)
		assert.Empty(t, got.Protocol)
		assert.Zero(t, got.Settings)
	})

	for state, want := range map[identitypb.ConnectionState]string{
		identitypb.ConnectionState_CONNECTION_STATE_UNSPECIFIED: "",
		identitypb.ConnectionState_CONNECTION_STATE_DRAFT:       connection.StateDraft,
		identitypb.ConnectionState_CONNECTION_STATE_ON:          connection.StateOn,
		identitypb.ConnectionState_CONNECTION_STATE_OFF:         connection.StateOff,
	} {
		got, err := savingOf(connectionCallsRequest(func(m *identitypb.SetSignInConnectionRequest) { m.Connection.State = state }))
		require.NoError(t, err, state)
		assert.Equal(t, want, got.State, state)
	}

	for name, change := range map[string]func(*identitypb.SetSignInConnectionRequest){
		"no connection":            func(m *identitypb.SetSignInConnectionRequest) { m.Connection = nil },
		"another tenant's":         func(m *identitypb.SetSignInConnectionRequest) { m.Connection.TenantId = "beta" },
		"one that names no tenant": func(m *identitypb.SetSignInConnectionRequest) { m.Connection.TenantId = "" },
		"an unknown state":         func(m *identitypb.SetSignInConnectionRequest) { m.Connection.State = 99 },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := savingOf(connectionCallsRequest(change))
			var refused *identity.Refusal
			require.ErrorAs(t, err, &refused)
			assert.Equal(t, connect.CodeInvalidArgument, refused.Code)
			assert.Equal(t, refusal.ConnectionInvalid, refused.Reason)
			assert.Zero(t, got)
		})
	}
}

// connectionCallsShown is a connection with something in every field.
func connectionCallsShown() connection.Shown {
	return connection.Shown{
		ID: "connection", TenantID: "acme", Name: "Acme sign-in", Protocol: connection.ProtocolOIDC,
		Settings: connection.Settings{OIDC: &connection.OIDCSettings{
			Issuer: connectionCallsIssuer, ClientID: "acme-client", AddressClaim: "upn", MustMatch: map[string]string{"organisation": "acme"},
		}},
		RedirectURI: "https://signin.example.com/company/acme/return", EntityID: "https://signin.example.com/company/acme",
		State: connection.StateDraft, MakesAccounts: true, Version: 7, LastUsedAtMs: 1_000_000, DomainID: "domain",
		ReplacesID: "another", TriedAtMs: 2_000_000, TrierUserID: "bob",
	}
}

// connectionCallsProto is connectionCallsShown as the contract writes it.
func connectionCallsProto() *identitypb.SignInConnection {
	return &identitypb.SignInConnection{
		Id: "connection", TenantId: "acme", Name: "Acme sign-in",
		Provider: &identitypb.SignInConnection_Oidc{Oidc: &identitypb.OidcConnection{
			Issuer: connectionCallsIssuer, ClientId: "acme-client", AddressClaim: "upn", MustMatch: map[string]string{"organisation": "acme"},
		}},
		RedirectUri: "https://signin.example.com/company/acme/return", EntityId: "https://signin.example.com/company/acme",
		State: identitypb.ConnectionState_CONNECTION_STATE_DRAFT, MakesAccounts: true, Version: 7,
		LastUsedAt: &timestamppb.Timestamp{Seconds: 1000}, DomainId: "domain", ReplacesConnectionId: "another",
		TriedAt: &timestamppb.Timestamp{Seconds: 2000}, TrierUserId: "bob",
	}
}

func TestConnectionProto(t *testing.T) {
	t.Parallel()

	t.Run("OpenID Connect", func(t *testing.T) {
		t.Parallel()
		got := connectionProto(connectionCallsShown())
		callsSame(t, connectionCallsProto(), got)
		callsAllSet(t, got, "saml")
		callsAllSet(t, got.GetOidc())
	})

	t.Run("SAML", func(t *testing.T) {
		t.Parallel()
		shown := connectionCallsShown()
		shown.Protocol = connection.ProtocolSAML
		shown.Settings = connection.Settings{SAML: &connection.SAMLSettings{
			MetadataXML: "<xml/>", MetadataURL: connectionCallsIssuer + "/metadata", ReadAtMs: 3_000_000,
		}}
		got := connectionProto(shown)
		callsSame(t, &identitypb.SamlConnection{MetadataXml: "<xml/>", MetadataUrl: connectionCallsIssuer + "/metadata"}, got.GetSaml())
		callsAllSet(t, got, "oidc")
	})

	t.Run("never used and never tried", func(t *testing.T) {
		t.Parallel()
		shown := connectionCallsShown()
		shown.LastUsedAtMs, shown.TriedAtMs = 0, 0
		callsAllSet(t, connectionProto(shown), "saml", "last_used_at", "tried_at")
	})

	t.Run("what the server noted of its health stays the server's", func(t *testing.T) {
		t.Parallel()
		shown := connectionCallsShown()
		shown.Settings.Health = connection.Health{Why: "unreachable", SinceMs: 1}
		assert.NotContains(t, prototext.Format(connectionProto(shown)), "unreachable")
	})

	for word, want := range map[string]identitypb.ConnectionState{
		connection.StateDraft: identitypb.ConnectionState_CONNECTION_STATE_DRAFT,
		connection.StateOn:    identitypb.ConnectionState_CONNECTION_STATE_ON,
		connection.StateOff:   identitypb.ConnectionState_CONNECTION_STATE_OFF,
		"":                    identitypb.ConnectionState_CONNECTION_STATE_UNSPECIFIED,
	} {
		assert.Equal(t, want, connectionProto(connection.Shown{State: word}).GetState(), word)
	}
}
