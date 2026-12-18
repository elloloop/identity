package app

import (
	"errors"
	"net/http"

	"github.com/elloloop/identity/internal/observability"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/samlidp"
)

// samlHandler is the browser-facing SAML IdP surface. In this slice it
// serves IdP metadata; the interactive SSO POST/Redirect binding and SLO
// are mounted by the same handler once the SSO-completion session bridge
// lands (see PR notes). It is registered only when the server serves SAML,
// so a disabled deployment returns 404 (route never mounted) — preserving
// the gate-off invariant. A project that has not turned SAML on, has no
// origin to derive an identity from, or is on no key answers 404 as well, and
// each project is published under its own identity and certificate only.
type samlHandler struct {
	resolver *service.SAMLIDPResolver
	logger   *zap.Logger
}

// register mounts the SAML routes on mux only when the server serves SAML.
// When disabled it mounts nothing, so /saml/* yields the mux's 404.
func (h *samlHandler) register(mux *http.ServeMux) {
	if !h.resolver.Enabled() {
		return
	}
	mux.HandleFunc(samlidp.MetadataPath, h.metadata)
}

func (h *samlHandler) metadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	serving, err := h.resolver.Resolve(r.Context())
	if errors.Is(err, service.ErrSAMLIDPDisabled) {
		http.NotFound(w, r)
		return
	}
	if errors.Is(err, service.ErrSAMLSigningKeyUnavailable) {
		// The project serves SAML but has no key to sign with: not "never
		// served", so not a 404, and never another project's key.
		observability.LoggerFor(r.Context(), h.logger).Error("saml_signing_key_unavailable", zap.Error(err))
		http.Error(w, "metadata unavailable", http.StatusServiceUnavailable)
		return
	}
	if err != nil {
		observability.LoggerFor(r.Context(), h.logger).Error("saml_identity_failed", zap.Error(err))
		http.Error(w, "metadata unavailable", http.StatusInternalServerError)
		return
	}
	md, err := serving.Issuer.Metadata(serving.Identity)
	if err != nil {
		observability.LoggerFor(r.Context(), h.logger).Error("saml_metadata_failed", zap.Error(err))
		http.Error(w, "metadata unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(md)
}
