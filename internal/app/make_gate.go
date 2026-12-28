package app

import (
	"github.com/elloloop/identity/internal/gate"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/store"
)

// makeGate makes the gate, which decides who may make which call. Nothing is served before it is there.
func makeGate(h *host, a *areas) error {
	meters, err := gate.NewMeters(observability.MeterFor(h.meters))
	if err != nil {
		return err
	}
	return put("gate", &a.gate.Service, gate.New, gate.Deps{
		DB:             h.db,
		Reads:          store.NewGateReads(h.db),
		PlatformAdmins: store.NewPlatformAdmins(h.db),

		Sessions:  &a.session,
		Secrets:   servers{h, a},
		Addresses: &a.account,
		Products:  h.kept.auth,
		Passwords: &a.account,
		Accounts:  &a.account,
		Projects:  &a.settings,
		Events:    &a.event,

		Asks: identity.Asks,
		Host: gate.Host{
			ConsoleProjectID: h.cfg.DeveloperProjectID,
			StaffProjectID:   h.cfg.StaffProjectID,
			AdminSecret:      h.cfg.AdminAPISecret,
			FirstAdminOff:    h.cfg.DisableFirstAdminBootstrap,
		},
		Meters: meters,
		Now:    h.now,
		Log:    h.log,
	})
}
