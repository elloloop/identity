package app

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/connection"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestMakeConnection(t *testing.T) {
	t.Parallel()

	t.Run("made", func(t *testing.T) {
		t.Parallel()
		h, _ := areasMade(t)
		areasMakes(t, h, &areas{}, "connection", makeConnection)
	})

	t.Run("its way can be asked before proof is made", func(t *testing.T) {
		t.Parallel()
		db, asked := areasNoDatabase(t)
		_, a := areasUpTo(t, areasGiven(t), db, "connection")
		assert.Nil(t, a.proof.Service)
		assert.Equal(t, identity.WayCompany, a.connection.Way())
		assert.Zero(t, asked.Load())
	})

	// What a company types is an address this server calls, so it must lead nobody into the host's own network.
	descriptions := map[string]func(address string) connection.Saving{
		connection.ProtocolOIDC: func(address string) connection.Saving {
			return connection.Saving{
				Protocol: connection.ProtocolOIDC, Secret: "secret-of-the-provider",
				Settings: connection.Settings{OIDC: &connection.OIDCSettings{Issuer: address, ClientID: "acme"}},
			}
		},
		connection.ProtocolSAML: func(address string) connection.Saving {
			return connection.Saving{
				Protocol: connection.ProtocolSAML,
				Settings: connection.Settings{SAML: &connection.SAMLSettings{MetadataURL: address}},
			}
		},
	}
	for protocol, describedAt := range descriptions {
		t.Run("a description inside the network is not read: "+protocol, func(t *testing.T) {
			t.Parallel()
			var asked atomic.Int64
			provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				asked.Add(1)
				w.WriteHeader(http.StatusNotFound)
			}))
			t.Cleanup(provider.Close)
			saves := func(change ...func(*Deps)) error {
				w := newAreasWorld(t, map[string]string{"acme": `{}`}, change...)
				w.company(t, "acme", "acme-company")
				in := describedAt(areasAt(t, provider, "/described"))
				in.TenantID, in.Name = "acme-company", "Acme"
				_, err := w.connection.Save(w.in(t, "acme"), in)
				return err
			}

			err := saves(areasReaches(provider), func(deps *Deps) { deps.Outside.Networks = nil })
			peopleRefused(t, err, connect.CodeFailedPrecondition, refusal.ConnectionUnreachable)
			assert.Zero(t, asked.Load(), "somebody inside the network was asked")

			// The same address is asked where the host says that its network may be, though it describes nothing.
			err = saves(areasReaches(provider))
			peopleRefused(t, err, connect.CodeFailedPrecondition, refusal.ConnectionUnreachable)
			assert.Positive(t, asked.Load())
		})
	}
}
