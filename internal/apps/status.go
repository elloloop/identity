package apps

import (
	"context"
	"fmt"
	"slices"

	"github.com/elloloop/identity/internal/identity"
)

// Listed is an app with how it is doing.
type Listed struct {
	Registered
	// Inside is how many live sessions it has.
	Inside int32
	// ClosesBy is how the app was seen to learn that somebody left, within the last day: "told", "asks", "renews", or
	// "" for one that keeps whoever left until its own session ends.
	ClosesBy string
	// TellingFailsSinceMs is since when it takes no word, or 0.
	TellingFailsSinceMs int64
	// SAMLMetadataURL is what a SAML app is given to know this service by, and the issuer of every answer to it. It is
	// empty for an app of another kind, and where the project serves no SAML apps.
	SAMLMetadataURL string
}

// The ways an app learns that somebody left.
const (
	ClosesTold   = "told"
	ClosesAsks   = "asks"
	ClosesRenews = "renews"
)

// seenForMs is how long what an app was seen to do says how it learns that somebody left.
const seenForMs = 24 * 60 * 60 * 1000

// statuses adds to apps how each is doing.
func (s *Service) statuses(ctx context.Context, apps []Registered) ([]Listed, error) {
	if len(apps) == 0 {
		return nil, nil
	}
	ids := make([]string, len(apps))
	for i, app := range apps {
		ids[i] = app.Client.ID
	}
	now := s.now()
	inside, err := s.d.Openings.CountLive(ctx, ids, now)
	if err != nil {
		return nil, fmt.Errorf("counting who is inside some apps: %w", err)
	}
	origin, err := s.samlOrigin(ctx, apps)
	if err != nil {
		return nil, err
	}
	listed := make([]Listed, len(apps))
	for i, app := range apps {
		listed[i] = Listed{
			Registered: app, Inside: inside[app.Client.ID], ClosesBy: closesBy(app.App, now),
			TellingFailsSinceMs: app.App.TellingFailsSinceMs,
		}
		if origin != "" && app.App.Kind == KindSAML {
			listed[i].SAMLMetadataURL = origin + samlPath(SAMLMetaPath, app.App.TenantID, app.Client.ID)
		}
	}
	return listed, nil
}

// samlOrigin returns where the project serves its SAML apps. It is empty where none of apps is one, and where the
// project serves none or has no address of its own yet: a list of apps is shown all the same.
func (s *Service) samlOrigin(ctx context.Context, apps []Registered) (string, error) {
	if !slices.ContainsFunc(apps, func(app Registered) bool { return app.App.Kind == KindSAML }) {
		return "", nil
	}
	provider, err := s.d.Settings.Provider(ctx)
	if err != nil {
		return "", fmt.Errorf("reading how the project serves its apps: %w", err)
	}
	if !provider.On || !provider.SAMLOn {
		return "", nil
	}
	origin, err := s.d.Origins.Of(ctx)
	if err != nil {
		return "", fmt.Errorf("reading the origin of the project: %w", err)
	}
	return origin, nil
}

// statusOf adds to one app how it is doing.
func (s *Service) statusOf(ctx context.Context, app Registered) (Listed, error) {
	listed, err := s.statuses(ctx, []Registered{app})
	if err != nil {
		return Listed{}, err
	}
	return listed[0], nil
}

// closesBy says how an app was seen to learn that somebody left, from what it did and never from what was set for it.
// An app that takes no word now is not one that is told, whatever it took before.
func closesBy(a identity.App, nowMs int64) string {
	lately := func(atMs int64) bool { return atMs >= nowMs-seenForMs }
	switch {
	case lately(a.LastToldAtMs) && a.TellingFailsSinceMs == 0:
		return ClosesTold
	case lately(a.LastAskedAtMs):
		return ClosesAsks
	case lately(a.LastRenewedAtMs):
		return ClosesRenews
	default:
		return ""
	}
}
