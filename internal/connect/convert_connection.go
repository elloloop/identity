package connect

import (
	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/connection"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// savingOf reads what somebody sends of a connection. What the server alone knows of one is not read and is no error,
// as an app sends back what it was given: the two addresses to type at the provider, the version, when it was used and
// tried, and what it replaces. One with no provider goes through, for Save to refuse with the rest that may be wrong.
func savingOf(m *identitypb.SetSignInConnectionRequest) (connection.Saving, error) {
	sent := m.GetConnection()
	if sent == nil || sent.GetTenantId() != m.GetTenantId() {
		return connection.Saving{}, identity.Refuse(connect.CodeInvalidArgument, refusal.ConnectionInvalid,
			"The connection must be there, and be one of the tenant the call names.")
	}
	state, known := connectionState(sent.GetState())
	if !known {
		return connection.Saving{}, identity.Refuse(connect.CodeInvalidArgument, refusal.ConnectionInvalid,
			"The state is none that a connection can have.")
	}
	in := connection.Saving{
		TenantID: m.GetTenantId(), ID: sent.GetId(), Name: sent.GetName(), Secret: m.GetClientSecret(), State: state,
		MakesAccounts: sent.GetMakesAccounts(), DomainID: sent.GetDomainId(), TrierUserID: sent.GetTrierUserId(),
		ExpectedVersion: m.GetExpectedVersion(), RequestID: m.GetClientRequestId(), Request: m,
	}
	switch provider := sent.GetProvider().(type) {
	case *identitypb.SignInConnection_Oidc:
		in.Protocol = connection.ProtocolOIDC
		in.Settings.OIDC = &connection.OIDCSettings{
			Issuer: provider.Oidc.GetIssuer(), ClientID: provider.Oidc.GetClientId(),
			AddressClaim: provider.Oidc.GetAddressClaim(), MustMatch: provider.Oidc.GetMustMatch(),
		}
	case *identitypb.SignInConnection_Saml:
		in.Protocol = connection.ProtocolSAML
		in.Settings.SAML = &connection.SAMLSettings{
			MetadataXML: provider.Saml.GetMetadataXml(), MetadataURL: provider.Saml.GetMetadataUrl(),
		}
	}
	return in, nil
}

// connectionState is the word for a state somebody sends, and empty where they send none. It says false of a number
// nobody knows.
func connectionState(state identitypb.ConnectionState) (word string, known bool) {
	switch state {
	case identitypb.ConnectionState_CONNECTION_STATE_UNSPECIFIED:
		return "", true
	case identitypb.ConnectionState_CONNECTION_STATE_DRAFT:
		return connection.StateDraft, true
	case identitypb.ConnectionState_CONNECTION_STATE_ON:
		return connection.StateOn, true
	case identitypb.ConnectionState_CONNECTION_STATE_OFF:
		return connection.StateOff, true
	default:
		return "", false
	}
}

// connectionStateProto is connectionState the other way round.
func connectionStateProto(word string) identitypb.ConnectionState {
	switch word {
	case connection.StateDraft:
		return identitypb.ConnectionState_CONNECTION_STATE_DRAFT
	case connection.StateOn:
		return identitypb.ConnectionState_CONNECTION_STATE_ON
	case connection.StateOff:
		return identitypb.ConnectionState_CONNECTION_STATE_OFF
	default:
		return identitypb.ConnectionState_CONNECTION_STATE_UNSPECIFIED
	}
}

// connectionProto is a connection as its company sees it. The metadata of a SAML provider is the one in use, also
// where it is read from an address.
func connectionProto(shown connection.Shown) *identitypb.SignInConnection {
	c := &identitypb.SignInConnection{
		Id:                   shown.ID,
		TenantId:             shown.TenantID,
		Name:                 shown.Name,
		RedirectUri:          shown.RedirectURI,
		EntityId:             shown.EntityID,
		State:                connectionStateProto(shown.State),
		MakesAccounts:        shown.MakesAccounts,
		Version:              shown.Version,
		LastUsedAt:           msToTimestamp(shown.LastUsedAtMs),
		DomainId:             shown.DomainID,
		ReplacesConnectionId: shown.ReplacesID,
		TriedAt:              msToTimestamp(shown.TriedAtMs),
		TrierUserId:          shown.TrierUserID,
	}
	if o := shown.Settings.OIDC; o != nil {
		c.Provider = &identitypb.SignInConnection_Oidc{Oidc: &identitypb.OidcConnection{
			Issuer: o.Issuer, ClientId: o.ClientID, AddressClaim: o.AddressClaim, MustMatch: o.MustMatch,
		}}
	}
	if s := shown.Settings.SAML; s != nil {
		c.Provider = &identitypb.SignInConnection_Saml{Saml: &identitypb.SamlConnection{
			MetadataXml: s.MetadataXML, MetadataUrl: s.MetadataURL,
		}}
	}
	return c
}
