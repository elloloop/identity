package netguard

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHTTPClientTrusting(t *testing.T) {
	t.Parallel()
	signed := newOutsideServer(t)
	roots := x509.NewCertPool()
	roots.AddCert(signed.Certificate())
	unsigned := newOutsideServer(t)
	loopback := loopbackPolicy(t).NewDialer(testTimeout)

	for name, tc := range map[string]struct {
		server   *outsideServer
		dialer   *Dialer
		roots    *x509.CertPool
		answers  bool
		distrust bool
	}{
		"a server the roots signed":         {server: signed, dialer: loopback, roots: roots, answers: true},
		"one they did not":                  {server: unsigned, dialer: loopback, roots: roots, distrust: true},
		"none trusts what the machine does": {server: signed, dialer: loopback, distrust: true},
		"none, and the other server":        {server: unsigned, dialer: loopback, distrust: true},
		"an address that is refused":        {server: signed, dialer: (*Policy)(nil).NewDialer(testTimeout), roots: roots},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			resp, err := tc.dialer.HTTPClientTrusting(testTimeout, tc.roots).Get(tc.server.URL)
			if tc.answers {
				require.NoError(t, err)
				defer func() { _ = resp.Body.Close() }()
				assert.Equal(t, http.StatusOK, resp.StatusCode)
				return
			}
			if err == nil {
				_ = resp.Body.Close()
			}
			if tc.distrust {
				var untrusted *tls.CertificateVerificationError
				assert.ErrorAs(t, err, &untrusted)
				return
			}
			assert.ErrorIs(t, err, ErrBlocked)
		})
	}

	t.Run("a redirect is not followed", func(t *testing.T) {
		t.Parallel()
		resp, err := loopback.HTTPClientTrusting(testTimeout, roots).Get(signed.URL + "/away")
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		assert.Equal(t, http.StatusFound, resp.StatusCode)
		assert.Zero(t, signed.followed.Load())
	})
}

// outsideServer is a server on loopback that speaks TLS with a certificate of its own. /away sends the caller on to
// another path of it, which counts who follows.
type outsideServer struct {
	*httptest.Server
	followed atomic.Int32
}

func newOutsideServer(t *testing.T) *outsideServer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	about := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "idp.example.com"},
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	certificate, err := x509.CreateCertificate(rand.Reader, about, about, key.Public(), key)
	require.NoError(t, err)

	server := &outsideServer{}
	server.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/away":
			http.Redirect(w, r, "/followed", http.StatusFound)
		case "/followed":
			server.followed.Add(1)
		}
	}))
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{certificate}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS12,
	}
	// Half of the calls end in a handshake that fails, as they should.
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}
