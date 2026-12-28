package app

import (
	"net/http"
	"strings"
	"testing"

	"github.com/elloloop/identity/internal/config"
)

// Through the full chain the SCIM path is throttled per client IP before the
// bearer check, so a caller guessing the token is refused with 429 and a
// Retry-After of the configured window once its quota is spent.
func TestSCIM_ThrottledThroughFullChain(t *testing.T) {
	cfg := newTestConfig()
	cfg.SCIMEnabled = true
	cfg.SCIMBearerToken = strings.Repeat("s", 32)
	cfg.SCIMProjectID = config.DefaultProjectIDFallback
	cfg.RateLimitSCIMPerIP = 2
	cfg.RateLimitWindowSeconds = 45
	handler, _, stop := buildTestApp(t, cfg)
	defer stop()

	for i := range 2 {
		if rec := scimReq(t, handler, http.MethodGet, "/scim/v2/Users", "wrong-token", ""); rec.Code != http.StatusUnauthorized {
			t.Fatalf("guess %d: status = %d, want 401", i+1, rec.Code)
		}
	}
	rec := scimReq(t, handler, http.MethodGet, "/scim/v2/Users", cfg.SCIMBearerToken, "")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("over quota: status = %d, want 429 even with the right token", rec.Code)
	}
	if got := rec.Header().Get("Retry-After"); got != "45" {
		t.Fatalf("Retry-After = %q, want the 45 s window", got)
	}
}
