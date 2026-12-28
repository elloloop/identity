package app

import (
	"time"

	"github.com/elloloop/identity/internal/apps"
	identityconnect "github.com/elloloop/identity/internal/connect"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/store"
)

// What no project sets about the apps of others, as it protects the server.
const (
	// appTriesAMinute is how many wrong secrets one network may send for one app in a minute.
	appTriesAMinute = 20
	// appsMost is how many apps a project may have of its own.
	appsMost = 100
	// appRequestsMost is how many requests to open one app may wait at once, and appRequestsOfOneMost how many of
	// those one network may have begun.
	appRequestsMost      = 10_000
	appRequestsOfOneMost = 32
)

// makeApps makes the apps that others made and our people open: who may, what they are told, and when they are told
// that it ended.
func makeApps(h *host, a *areas) error {
	meters, err := apps.NewMeters(observability.MeterFor(h.meters))
	if err != nil {
		return err
	}
	return put("apps", &a.apps.Service, apps.New, apps.Deps{
		DB:       h.db,
		Clients:  store.NewOIDCClients(h.db),
		Apps:     store.NewApps(h.db),
		Lines:    store.NewAppLines(h.db),
		Openings: store.NewAppSessions(h.db),
		Requests: store.NewOIDCAuthorizations(h.db),
		Consents: store.NewOIDCConsents(h.db),

		Projects: &a.settings,
		Rules:    &a.tenant,
		Sessions: &a.session,
		Ending:   a.ending(),
		Events:   &a.event,

		Visitors:   &a.session,
		People:     appPeople{a},
		Groups:     store.NewGroups(h.db),
		Holds:      store.NewSessions(h.db),
		Places:     store.NewMemberships(h.db),
		Programs:   &a.grant,
		Services:   store.NewResourceServers(h.db),
		Looks:      &a.words,
		Settings:   identityconnect.NewProjectApps(h.cfg, h.projects, h.kept.auth),
		Origins:    h.own,
		Signer:     h.signer,
		SAMLKeys:   samlKeys{keys: h.kept.samlKeys},
		TenantKeys: store.NewTenantSAMLKeys(h.db),
		Seals:      h.secrets,
		Tries:      middleware.NewFixedWindowLimiter(time.Minute, appTriesAMinute, 0),
		Meters:     meters,

		HTTP: h.client,
		Limits: apps.Limits{
			ProjectApps: appsMost,
			Requests:    store.RequestLimits{PerClient: appRequestsMost, PerRequester: appRequestsOfOneMost},
		},
		Now: h.now,
		Log: h.log,
	})
}
