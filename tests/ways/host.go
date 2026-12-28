//go:build e2e || load

package ways

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"runtime/debug"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.uber.org/zap"

	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/jwt/file"
)

// What the host of a World sets, and a journey may need to know.
const (
	// adminSecret makes the host's first admin and passes nothing else.
	adminSecret = "the-secret-that-makes-the-first-admin"
	// staffProject is the project whose accounts are the host's staff.
	staffProject = "staff"
	// issuerURL and audience are what every token names.
	issuerURL = "https://identity.example"
	audience  = "ways"
	// hostNumber is where the host's texts come from.
	hostNumber = "+15550100"
)

// options are what one service of the World is started with: the settings of its host, and the World's own in place of
// everything outside. It does nothing by itself, as Settle runs its work.
func (w *World) options() identityserver.Options {
	w.T.Helper()
	return identityserver.Options{
		Config:                w.settings(),
		Logger:                zap.New(w.Log.core),
		TracerProvider:        sdktrace.NewTracerProvider(),
		MeterProvider:         sdkmetric.NewMeterProvider(),
		MetricsRegistry:       prometheus.NewRegistry(),
		Signer:                w.signer,
		EmailTransport:        w.Post,
		SMSSender:             shortMessages{w.Texts},
		TemplateMessageSender: templates{w.Texts},
		DNSResolver:           w.DNS,
		Outside: identityserver.Outside{
			Networks:  w.Outside.Allowed,
			Roots:     w.Outside.Roots,
			Resolver:  w.Outside,
			Providers: w.Outside.providers(),
		},
		Clock:        w.Clock.Now,
		ByHand:       !w.setup.working,
		DatabasePool: w.pool,
	}
}

// pool changes the settings of a service's pool of connections. Many Worlds share one database server, which has a
// bounded number of them for all.
func (w *World) pool(c *pgxpool.Config) {
	prepared := c.PrepareConn
	c.PrepareConn = func(ctx context.Context, conn *pgx.Conn) (bool, error) {
		// With enough such calls at once, each waits for ever for what the others hold.
		if store.Inside(ctx) {
			w.T.Errorf("a call that has a connection to the database took another:\n%s", debug.Stack())
		}
		return prepared(ctx, conn)
	}
	if w.setup.ownStore {
		return // Its server has room, and one that is gone must be found gone at once.
	}
	c.BeforeConnect = storetest.WaitForRoom
	c.MaxConnIdleTime, c.HealthCheckPeriod = time.Second, time.Second // One that nobody uses is for another World.
}

// settings are the server's own, with what the options of New change. Everything a server can do is on, as it is for
// the products to choose from.
func (w *World) settings() identityserver.Config {
	w.T.Helper()
	keys, err := samlKeys()
	if err != nil {
		w.T.Fatalf("making the keys of the service: %v", err)
	}
	c := identityserver.OptionsFromEnv().Config
	c.PostgresDSN = w.Database.DSN
	c.PostgresMaxConns = 5

	c.ProjectLookJSON = `{"link_base":"https://app.example.com"}`
	c.JWTIssuer, c.JWTAudience, c.JWTRequireAudience = issuerURL, audience, true
	c.TrustedProxies = "127.0.0.1/32"
	// A call's lines are found by the trace its caller names.
	c.TraceTrustAllCallers = true

	// The host has texts to lend its products. They go to Texts, which stands in for the provider named here.
	c.SMSEnabled, c.SMSProvider = true, config.SMSProviderAzure
	c.SMSAzureConnectionString, c.SMSAzureFrom = "endpoint=https://texts.example/;accesskey="+hostKey("texts"), hostNumber

	c.StaffProjectID, c.AdminAPISecret = staffProject, adminSecret
	c.ProjectSecretsKey = hostKey("secrets of projects")
	c.TOTPEncryptionKey, c.TOTPRecoveryPepper = hostKey("authenticators"), hostKey("recovery codes")
	c.SAMLSigningKey, c.SAMLSigningCert = keys.key, keys.certificate

	// What ends in one service has ended in all of them at the next call.
	c.RevocationMode = config.RevocationModeSession
	c.SessionCacheTTLSeconds, c.TenantStatusCacheTTLSeconds, c.ProjectResolutionCacheTTLSeconds = 0, 0, 0

	c.WebhooksEnabled = true
	c.NonHumanIdentitiesEnabled = true
	c.OIDCProviderEnabled, c.SAMLIDPEnabled = true, true
	c.SCIMEnabled, c.ManagedAccountsEnabled = true, true
	c.ProjectWaysJSON = `{"companies":"people"}`
	c.TenantSelectionEnabled = true
	letsProductsBeOwned(&c)
	for _, change := range w.setup.host {
		change(&c)
	}
	return c
}

// hostKey is a key of 32 bytes in base64, the same in every service of a World.
func hostKey(use string) string {
	key := sha256.Sum256([]byte(use))
	return base64.StdEncoding.EncodeToString(key[:])
}

// newSigner signs the tokens of a World by its clock. All its services share it, as they do in production.
func newSigner(t testing.TB, clock *Clock) jwt.Signer {
	t.Helper()
	signer, err := file.GenerateInMemory("ways", 0, file.Options{Now: clock.Now})
	if err != nil {
		t.Fatalf("making the key of the tokens: %v", err)
	}
	return signer
}

// pair is a key and its certificate, as a server's settings take them.
type pair struct{ key, certificate string }

// samlKeys are what the service signs its assertions with. Every World of a run uses the same, as making one takes
// long.
var samlKeys = sync.OnceValues(func() (pair, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return pair{}, fmt.Errorf("make a key: %w", err)
	}
	template := certificateFor("identity.example")
	made, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return pair{}, fmt.Errorf("make a certificate: %w", err)
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return pair{}, fmt.Errorf("write a key out: %w", err)
	}
	return pair{
		key:         string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded})),
		certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: made})),
	}, nil
})

// certificateFor is a certificate for one name. It is good at any time of a World's clock and of the machine's, as TLS
// reads the machine's and a journey may last for years.
func certificateFor(name string) *x509.Certificate {
	first, last := time.Now(), newClock().Now()
	if last.Before(first) {
		first, last = last, first
	}
	return &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name},
		NotBefore:    first.AddDate(-1, 0, 0),
		NotAfter:     last.AddDate(50, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
}
