package netguard

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"time"
)

// HTTPClientTrusting is HTTPClient, whose servers show a certificate that roots signed. nil trusts what the machine
// trusts. Everything the dialer refuses stays refused.
func (d *Dialer) HTTPClientTrusting(timeout time.Duration, roots *x509.CertPool) *http.Client {
	client := d.HTTPClient(timeout)
	if roots != nil {
		client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	}
	return client
}
