package identityserver_test

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/config"
)

// An event the receiver refused still waits for its next try: it is undelivered, not done.
func TestDrainEvents_CountsAbandonedDeliveries(t *testing.T) {
	t.Parallel()
	hook := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(hook.Close)
	roots := x509.NewCertPool()
	roots.AddCert(hook.Certificate())
	srv := newTestServerWith(t, func(c *config.Config) {
		c.WebhooksEnabled = true
		c.WebhooksBackoffBaseSeconds = 1
		c.WebhooksBackoffMaxSeconds = 1
		c.WebhooksWorkerIntervalSeconds = 3600
		c.WebhooksBatchSize = 10
		c.WebhookSubscriptions = `[{"url":"` + hook.URL + `","secret":"s","event_types":["user.created"]}]`
	}, func(o *identityserver.Options) {
		// The receiver is on loopback, which every delivery's outbound guard refuses unless the host names it.
		o.Outside = identityserver.Outside{Networks: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, Roots: roots}
	})
	web := httptest.NewServer(srv.Handler())
	t.Cleanup(web.Close)
	_, err := identityv1connect.NewIdentityServiceClient(web.Client(), web.URL).PasswordSignup(context.Background(),
		connect.NewRequest(&identitypb.PasswordSignupRequest{Email: "alice@acme.example", Password: "Password-12345678a"}))
	if err != nil {
		t.Fatalf("PasswordSignup: %v", err)
	}

	undelivered, err := srv.DrainEvents(context.Background())
	if err != nil || undelivered != 1 {
		t.Fatalf("DrainEvents = %d, %v; want 1 delivery that still waits", undelivered, err)
	}
}
