package directory

import (
	"context"
	"fmt"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
)

// quietAfterMs is how long a directory may say nothing before somebody should look. The large ones call every forty
// minutes or so, and each at least once a day.
const quietAfterMs = 24 * 60 * 60 * 1000

// quietNamed is how many quiet directories one line of the log names. It counts them all.
const quietNamed = 20

// SweepAsked forgets the people a directory deleted, once they no longer count for its limit.
func (s *Service) SweepAsked(ctx context.Context) (int, error) {
	counted := identity.ProjectOf(ctx).Ways.Times.DirectoryHoldSeconds * 1000
	forgotten, err := s.people.Forget(ctx, s.now()-counted)
	if err != nil {
		return 0, fmt.Errorf("forgetting the people a directory deleted: %w", err)
	}
	return forgotten, nil
}

// SweepQuiet counts the directories of a project that have a token and were not heard from in a day, and writes the
// count for whoever watches the service. The admins of the company see when it was last heard in their settings.
func (s *Service) SweepQuiet(ctx context.Context) (int, error) {
	quiet, err := s.tokens.Quiet(ctx, s.now()-quietAfterMs)
	if err != nil {
		return 0, fmt.Errorf("reading which directories are quiet: %w", err)
	}
	if len(quiet) == 0 {
		return 0, nil
	}
	observability.LoggerFor(ctx, s.logger).Info("directories_quiet",
		refusal.ProjectID(identity.ProjectOf(ctx).ID), zap.Int("count", len(quiet)),
		zap.Strings("tenant_ids", quiet[:min(len(quiet), quietNamed)]))
	return len(quiet), nil
}
