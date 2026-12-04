package app

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/idv"
	"github.com/elloloop/identity/pkg/netguard"
)

// A project's own provider is an endpoint the project supplied, so it
// connects only through the outbound address guard: an address the guard
// does not allow is refused before anything is sent. (The guard's own tests
// cover an operator's allowed range being reached.)
func TestProjectIDVProviderFactory_ConnectsThroughTheGuard(t *testing.T) {
	called := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	build, err := projectIDVProviderFactory(&config.Config{IDVAzureSessionTTLSec: 600})
	require.NoError(t, err)
	provider, err := build("azure", srv.URL, "acme-key")
	require.NoError(t, err)
	_, err = provider.BeginVerification(context.Background(), idv.Request{UserID: "u1"})
	require.Error(t, err)
	assert.True(t, errors.Is(err, netguard.ErrBlocked), "a loopback endpoint is refused by the guard: %v", err)
	assert.False(t, called, "nothing reached the endpoint")

	_, err = build("onfido", srv.URL, "acme-key")
	require.Error(t, err, "only the providers a project may bring are built")
}
