//go:build e2e || load

package ways

import (
	"net/http"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/identityserver"
)

func TestAServerLetsProductsBeOwned(t *testing.T) {
	t.Parallel()
	var c identityserver.Config
	letsProductsBeOwned(&c)
	assert.True(t, c.ConsoleEnabled)
	assert.Equal(t, consoleProject, c.DeveloperProjectID)
	assert.NotEmpty(t, c.SMTPFrom)
	assert.Equal(t, relayInclude, c.EmailRelaySPF)
	assert.Equal(t, "s1._domainkey=s1.relay.example", c.EmailRelayDKIM)
}

func TestEveryProductOfAWorldHasOneHost(t *testing.T) {
	t.Parallel()
	bare := &World{T: t}
	assert.Same(t, bare, bare.hosting().w)
	assert.NotSame(t, bare.hosting(), bare.hosting(), "a host was kept, though no product brought it")

	w := postWorld(t)
	h := w.hosting()
	assert.Same(t, w.Product.host, h)
	beta := h.product("p-2", "Beta")
	h.takes(beta)
	assert.Equal(t, "auth.beta.example", beta.Host)
	assert.Equal(t, []*Product{w.Product, beta}, h.all())
}

func TestTheStaffsProjectIsReachedByItsKey(t *testing.T) {
	t.Parallel()
	t.Run("the server wrote it down", func(t *testing.T) {
		t.Parallel()
		w := postWorld(t)
		zap.New(w.Log.core).Info("staff_project_ensured", zap.String("project_id", "staff"), zap.String("publishable_key", "pk-1"))
		assert.Equal(t, "pk-1", w.hosting().staffKey())
	})
	t.Run("a server that did not fails the test", func(t *testing.T) {
		t.Parallel()
		own := failing(t, func(own *worldT) {
			w := postWorld(own)
			zap.New(w.Log.core).Info("staff_project_ensured", zap.String("project_id", "staff"))
			w.hosting().staffKey()
		})
		assert.Contains(t, own.told(), "has no publishable_key")
	})
}

func TestADomainLetsTheHostSendForIt(t *testing.T) {
	t.Parallel()
	w := postWorld(t)
	w.DNS = newDNS()
	w.hosting().maySendFor("auth.harbour.example")
	for name, want := range map[string]string{
		"auth.harbour.example":               "v=spf1 include:spf.relay.example ~all",
		"s1._domainkey.auth.harbour.example": relayKey,
		"s1.relay.example":                   relayKey,
		"_dmarc.auth.harbour.example":        "v=DMARC1; p=quarantine",
	} {
		records, err := w.DNS.LookupTXT(t.Context(), name)
		require.NoError(t, err, name)
		assert.Equal(t, []string{want}, records, name)
	}
}

func TestAServiceSendsItsHeaderWithEveryCall(t *testing.T) {
	t.Parallel()
	w := postWorld(t)
	got := make(chan http.Header, 1)
	hosts := make(chan string, 1)
	w.nodes = append(w.nodes, worldNode(t, w, http.HandlerFunc(func(res http.ResponseWriter, r *http.Request) {
		got <- r.Header
		hosts <- r.Host
		http.Error(res, "no", http.StatusUnauthorized)
	})))
	for name, c := range map[string]struct {
		sent http.Header
		want string
	}{
		"with a key": {oneHeader("X-Key", "a.b"), "a.b"},
		"as nobody":  {nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := w.client("auth.harbour.example", c.sent).GetProjectConfig(t.Context(), connect.NewRequest(worldAsks("p-1")))
			require.Error(t, err)
			assert.Equal(t, c.want, (<-got).Get("X-Key"))
			assert.Equal(t, "auth.harbour.example", <-hosts)
		})
	}
}
