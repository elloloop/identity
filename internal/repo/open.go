// Package repo opens the database, which is Postgres, and makes the stores that share its connections.
package repo

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"go.uber.org/zap"

	pgrepo "github.com/elloloop/identity/internal/repo/postgres"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/store"
)

// Config says which database to open, and how.
type Config struct {
	// PostgresDSN is the address of the database. Required.
	PostgresDSN string
	// ProjectID is the storage shard the boot-default Repository binds
	// to (ADR-0002): the Project is identity's isolation shard, so the
	// data-plane partition is the project id. Per-request scopes are derived
	// from it via WithProject. Required.
	ProjectID string

	PostgresMaxConns int
	// PostgresConnTimeoutMs is the per-acquire pgx pool connection timeout in
	// milliseconds; Build converts it to a time.Duration for pgrepo.Config.
	// Zero leaves pgrepo's own DefaultConnTimeout in effect.
	PostgresConnTimeoutMs int
	PostgresAutoMigrate   bool
	// PostgresSchemaLater leaves the schema alone until Built.PrepareSchema is called.
	PostgresSchemaLater bool
	// DatabasePool changes the settings of the pool before it is opened; nil
	// leaves them as they are.
	DatabasePool func(*pgxpool.Config)

	// RequireVerifiedAuthDomain restricts a project's primary auth-domain
	// (the host that drives branded link URLs) to DNS-verified hostnames
	// when true (the safe default). When false, a deployer opts into letting
	// an unverified is_primary host drive branded links. Threaded into the
	// ProjectStore resolver.
	RequireVerifiedAuthDomain bool
}

// Built is the open database with the stores that share its connections. Close closes it for all of them.
type Built struct {
	Repository service.Repository

	// ProjectStore holds the projects themselves, and what is kept beside them for the whole server.
	ProjectStore *pgrepo.ProjectStore

	TenantStore *pgrepo.TenantStore

	db     *store.DB
	close  func()
	schema func(ctx context.Context) error
}

// PrepareSchema migrates the database, or refuses one that is behind, where Config.PostgresSchemaLater held it back.
func (b *Built) PrepareSchema(ctx context.Context) error {
	if err := b.schema(ctx); err != nil {
		return fmt.Errorf("repo: Build: postgres: %w", err)
	}
	return nil
}

// Close gives the connections back. Nothing made from b works afterwards.
func (b *Built) Close() { b.close() }

// Build opens the database cfg names.
func Build(ctx context.Context, cfg Config, logger *zap.Logger) (*Built, error) {
	if logger == nil {
		logger = zap.NewNop()
	}
	if cfg.PostgresDSN == "" {
		return nil, errors.New("the server keeps everything in PostgreSQL: set GATEWAY_POSTGRES_DSN to its address")
	}
	if cfg.ProjectID == "" {
		return nil, errors.New("repo: Build: no ProjectID, the project whose rows the repository reads")
	}
	if cfg.PostgresMaxConns > math.MaxInt32 {
		return nil, fmt.Errorf("repo: Build: postgres max connections exceeds int32: %d", cfg.PostgresMaxConns)
	}
	opened, err := pgrepo.New(ctx, pgrepo.Config{
		DSN:         cfg.PostgresDSN,
		MaxConns:    int32(cfg.PostgresMaxConns), // #nosec G115 -- bounds checked above.
		ConnTimeout: time.Duration(cfg.PostgresConnTimeoutMs) * time.Millisecond,
		AutoMigrate: cfg.PostgresAutoMigrate,
		SchemaLater: cfg.PostgresSchemaLater,
		ProjectID:   cfg.ProjectID,

		DatabasePool: cfg.DatabasePool,
	})
	if err != nil {
		return nil, fmt.Errorf("repo: Build: postgres: %w", err)
	}
	return &Built{
		Repository:   opened,
		ProjectStore: pgrepo.NewProjectStore(opened, cfg.RequireVerifiedAuthDomain, logger),
		TenantStore:  pgrepo.NewTenantStore(opened),
		db:           opened.Store(),
		close:        opened.Close,
		schema:       opened.PrepareSchema,
	}, nil
}
