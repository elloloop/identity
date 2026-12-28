package app

import (
	"testing"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

func wiringAuth(t *testing.T, repo service.Repository) *service.AuthService {
	t.Helper()
	cfg := newTestConfig()
	cfg.NonHumanIdentitiesEnabled = true
	return service.NewAuthServiceWithOAuth(repo, cfg, jwttest.NewSigner(t, "wiring"),
		audit.NewLogger(nil, "test", zap.NewNop()), nil, zap.NewNop(), nil)
}
