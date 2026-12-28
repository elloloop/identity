package app

import (
	"errors"
	"slices"
	"time"

	"github.com/elloloop/identity/internal/app/ui"
	"github.com/elloloop/identity/internal/config"
	identityconnect "github.com/elloloop/identity/internal/connect"
	"github.com/elloloop/identity/internal/connection"
	"github.com/elloloop/identity/internal/older"
	"github.com/elloloop/identity/internal/store"
)

// makeOlder makes the calls of older apps, answered from the same proofs and sessions. It comes after proof, whose
// Service it is handed and not its place, as the calls it makes there are those of the wire.
func makeOlder(h *host, a *areas) error {
	if a.proof.Service == nil {
		return errors.New("older is made after proof")
	}
	return put("older", &a.older.Service, older.New, older.Deps{
		Log:          h.log,
		DB:           h.db,
		Proofs:       store.NewOlderProofs(h.db),
		Attempts:     store.NewProofAttempts(h.db),
		Steps:        store.NewUpgradeSteps(h.db),
		Move:         store.NewOlderMove(h.db),
		Proving:      identityconnect.NewOlderProving(a.proof.Service),
		Names:        &a.account,
		Hosted:       hosted{h, a},
		Today:        today{h, a},
		Events:       &a.event,
		Teller:       &a.message,
		Projects:     &a.settings,
		Kept:         a.settings.Carrier(),
		Host:         olderHost(h.cfg),
		SharedIssuer: connection.SharedIssuer,
		Now:          h.now,
	})
}

// olderHost is what the host's own settings say for its projects: the one it serves by itself, and those of its
// developers and its staff where it names them.
func olderHost(cfg *config.Config) older.Host {
	own := []string{cfg.DefaultProjectID, cfg.DeveloperProjectID, cfg.StaffProjectID}
	host := older.Host{
		OwnProjects:    slices.DeleteFunc(own, func(id string) bool { return id == "" }),
		DefaultProject: cfg.DefaultProjectID,
		Phones:         cfg.HasDefaultSMS(),
		LockoutSeconds: int64(cfg.LoginLockout() / time.Second),
	}
	if cfg.ConsoleEnabled {
		host.ConsoleProject, host.ConsolePath = cfg.DeveloperProjectID, ui.ConsolePath
	}
	return host
}
