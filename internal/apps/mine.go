package apps

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
)

// MyApp is an app that somebody's login opens, or would open with one more proof.
type MyApp struct {
	ClientID string
	Name     string
	// LogoURL is empty for a mark on a host that the project names no longer.
	LogoURL    string
	LaunchURL  string
	TenantID   string
	TenantName string
	AppRole    string
	Door       string
	Missing    identity.Missing
}

// Mine returns the apps the caller's login opens: the project's first, then each company's.
//
// Each is judged as its own door would judge it now, so the list never shows an app that says no when it is opened. A
// place that is paused or suspended gives none, as nothing the person proves opens one there.
func (s *Service) Mine(ctx context.Context) ([]MyApp, error) {
	caller := identity.CallerOf(ctx)
	places, _, err := s.d.Sessions.Places(ctx, caller.SID)
	if err != nil {
		return nil, fmt.Errorf("reading the places of somebody who lists their apps: %w", err)
	}
	names, ids := make(map[string]string, len(places)), make([]string, 0, len(places))
	for _, place := range places {
		if !place.Suspended && !place.Paused {
			names[place.TenantID] = place.Name
			ids = append(ids, place.TenantID)
		}
	}

	whole, err := s.listed(ctx, ids, caller.Claims.OpensCompaniesOnly())
	if err != nil {
		return nil, err
	}
	var mine []MyApp
	hosts := identity.ProjectOf(ctx).Look.LogoHosts
	at := make(map[string]seen, len(ids)+1)
	for _, app := range whole {
		who, known := at[app.App.TenantID]
		if !known {
			if who, err = s.visitor(ctx, app.App, caller.UserID, caller.SID, caller.Network); err != nil {
				return nil, err
			}
			at[app.App.TenantID] = who
		}
		o := Open(app.App, app.Lines, who.Token, who.Visitor, who.Groups, 0)
		if !o.Fits || (o.Door != "" && o.Door != door.MoreProofNeeded) {
			continue
		}
		mark := app.App.LogoURL
		if !goodMark(mark, hosts) {
			mark = ""
		}
		mine = append(mine, MyApp{
			ClientID:   app.Client.ID,
			Name:       app.Client.Name,
			LogoURL:    mark,
			LaunchURL:  app.App.LaunchURL,
			TenantID:   app.App.TenantID,
			TenantName: names[app.App.TenantID],
			AppRole:    o.AppRole,
			Door:       o.Door,
			Missing:    o.Missing,
		})
	}
	inOrder(mine)
	return mine, nil
}

// listed reads the apps with a place to start that these companies have, and the project's own unless the session opens
// companies alone. It takes three reads, however many there are.
func (s *Service) listed(ctx context.Context, tenantIDs []string, companiesAlone bool) ([]Registered, error) {
	apps, err := s.d.Apps.Listed(ctx, tenantIDs)
	if err != nil {
		return nil, fmt.Errorf("reading the apps of somebody: %w", err)
	}
	if companiesAlone {
		apps = slices.DeleteFunc(apps, func(app identity.App) bool { return app.TenantID == "" })
	}
	if len(apps) == 0 {
		return nil, nil
	}
	ids := make([]string, len(apps))
	for i, app := range apps {
		ids[i] = app.ClientID
	}
	clients, err := s.d.Clients.Some(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("reading the clients of somebody's apps: %w", err)
	}
	lines, err := s.d.Lines.Of(ctx, ids...)
	if err != nil {
		return nil, fmt.Errorf("reading the lines of somebody's apps: %w", err)
	}
	return appsTogether(clients, apps, lines), nil
}

// inOrder sorts apps as a page lists them: the project's own first, then by the company's name, then by the app's, each
// without regard to case. Where two names are alike the id decides, so the list never jumps, and the apps of two
// companies of one name do not mix.
func inOrder(apps []MyApp) {
	slices.SortFunc(apps, func(a, b MyApp) int {
		if ownA, ownB := a.TenantID == "", b.TenantID == ""; ownA != ownB {
			if ownA {
				return -1
			}
			return 1
		}
		return cmp.Or(
			strings.Compare(strings.ToLower(a.TenantName), strings.ToLower(b.TenantName)),
			strings.Compare(a.TenantID, b.TenantID),
			strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)),
			strings.Compare(a.ClientID, b.ClientID),
		)
	})
}
