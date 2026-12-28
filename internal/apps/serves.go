package apps

import (
	"context"
	"fmt"
)

// Serves says whether the project lets its people open other apps, and whether by SAML too. The addresses of what it
// does not serve answer as if they were not there.
func (s *Service) Serves(ctx context.Context) (oidc, saml bool, err error) {
	provider, err := s.d.Settings.Provider(ctx)
	if err != nil {
		return false, false, fmt.Errorf("reading how the project serves its apps: %w", err)
	}
	return provider.On, provider.On && provider.SAMLOn, nil
}
