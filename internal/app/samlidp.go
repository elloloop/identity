package app

import (
	"crypto/x509"
	"fmt"
	"time"

	"go.uber.org/zap"
)

// samlCertificateNotice is how long before the end of the host's certificate the server starts to say so.
const samlCertificateNotice = 30 * 24 * time.Hour

// noteSAMLCertificate says at a start that the certificate the host signs with has run out, or soon will. It stops
// nothing: a restart would otherwise take every sign-in of every project down with it.
func noteSAMLCertificate(certDER []byte, now time.Time, log *zap.Logger) error {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return fmt.Errorf("GATEWAY_SAML_SIGNING_CERT: %w", err)
	}
	switch left := cert.NotAfter.Sub(now); {
	case left <= 0:
		log.Warn("saml_idp_certificate_expired", zap.Time("not_after", cert.NotAfter))
	case left < samlCertificateNotice:
		log.Warn("saml_idp_certificate_expires", zap.Time("not_after", cert.NotAfter))
	}
	return nil
}
