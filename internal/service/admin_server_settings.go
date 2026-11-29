package service

import (
	"context"

	"github.com/elloloop/identity/internal/config"
)

// WithServerConfig gives the service the configuration the server runs with,
// so AdminGetServerSettings can describe it, and returns the service for
// chaining. Without one that RPC returns ErrUnimplemented.
func (s *ControlPlaneAdminService) WithServerConfig(cfg *config.Config) *ControlPlaneAdminService {
	s.serverConfig = cfg
	return s
}

// AdminGetServerSettings returns every GATEWAY_* setting with the value the
// server is running with, a value that may be a secret withheld
// (config.Config.ServerSettings).
func (s *ControlPlaneAdminService) AdminGetServerSettings(ctx context.Context, caller OperatorCredentials) ([]config.ServerSetting, error) {
	if _, err := s.authorize(ctx, caller, operatorRead); err != nil {
		return nil, err
	}
	if s.serverConfig == nil {
		return nil, ErrUnimplemented
	}
	return s.serverConfig.ServerSettings(), nil
}
