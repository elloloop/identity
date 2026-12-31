package app

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/connection"
	"github.com/elloloop/identity/internal/older"
	"github.com/elloloop/identity/internal/repo/postgres"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/settings"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/words"
)

// ErrTooOldToLook says that the database is not yet at the newest version of the release before this one.
var ErrTooOldToLook = errors.New("the database is older than what this release moves")

// LookBeforeMove finds what the move to this release would meet in a database that is at state, with the settings the
// new server will have. moved says that the move was made already, and then there is nothing to find. It writes nothing.
func LookBeforeMove(
	ctx context.Context, cfg *config.Config, pool *pgxpool.Pool, state postgres.MigrationState,
) (found []older.Finding, moved bool, err error) {
	switch {
	case state.Version > older.VersionMoved, state.Version == older.VersionMoved && !state.Dirty:
		return nil, true, nil
	case state.Version < older.VersionLookedAt, state.Version == older.VersionLookedAt && state.Dirty:
		return nil, false, fmt.Errorf("%w: it is at version %d and has to be at %d, clean. "+
			"Run `identity migrate` of the release before this one first", ErrTooOldToLook, state.Version, older.VersionLookedAt)
	}
	defaults, err := settings.ReadHost(cfg.ProjectWaysJSON, cfg.ProjectLookJSON, words.CheckLook)
	if err != nil {
		return nil, false, err
	}
	db := store.New(pool)
	projects := settings.New(settings.Deps{
		DB:         db,
		Projects:   store.NewProjects(db),
		Names:      store.NewIdentifiers(db),
		Host:       defaults,
		LookFits:   words.CheckLook,
		PublicMail: cfg.IsPublicEmailDomain,
		Record:     service.AuthDomainRecord,
	})
	found, err = older.New(older.Deps{
		DB:           db,
		Move:         store.NewOlderMove(db),
		Projects:     projects,
		Kept:         projects.Carrier(),
		Host:         olderHost(cfg, cfg.TemplateMessageProvider != ""),
		SharedIssuer: connection.SharedIssuer,
	}).Look(ctx)
	return found, false, err
}
