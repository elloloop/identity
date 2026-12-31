package postgres

import (
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Config controls how the postgres repository connects to its database.
//
// DSN is the libpq-style connection string, e.g.
//
//	postgres://user:pass@host:5432/dbname?sslmode=disable
//
// MaxConns caps the underlying pgxpool. A zero value means "use the
// pgxpool default" (currently 4 + GOMAXPROCS-ish). 25 is the suggested
// default for an identity service node (see DefaultMaxConns).
//
// ConnTimeout is the per-acquire timeout used when checking a connection
// out of the pool. It does NOT bound the total query time — callers
// are still responsible for passing a context with the appropriate
// deadline.
//
// AutoMigrate controls whether New() applies pending schema migrations
// on first connect. Production deploys leave it false and run `identity
// migrate` from a deploy pipeline instead; New() then refuses, with
// ErrSchemaVersion, a database that is not at the latest migration this
// binary embeds, or is dirty.
//
// ProjectID is the project (storage shard) whose rows this repository
// instance writes and reads. Per ADR-0002 the Project is identity's
// isolation shard: every data-plane row carries project_id and the
// mandatory `WHERE project_id = $1` predicate is bound here. Multi-project
// deployments derive a per-request scope via WithProject; the common
// zero-config single-project boot plumbs cfg.DefaultProjectID straight
// through.
//
// DatabasePool changes the settings of the pool right before it is opened,
// when every setting has its value; what it sets wins. nil leaves them as they
// are. PrepareConn holds every connection to the project that asked for it, so
// a hook that sets one of its own calls the one it finds.
type Config struct {
	DSN         string
	MaxConns    int32
	ConnTimeout time.Duration
	AutoMigrate bool

	// SchemaLater opens without reaching the database or looking at its schema, for a server that reads its settings before it migrates.
	// Whoever sets it calls PrepareSchema before anything is read.
	SchemaLater bool
	ProjectID   string

	DatabasePool func(*pgxpool.Config)
}

// DefaultMaxConns is used when Config.MaxConns is zero.
const DefaultMaxConns int32 = 25

// DefaultConnTimeout is used when Config.ConnTimeout is zero.
const DefaultConnTimeout = 5 * time.Second

func (c *Config) applyDefaults() {
	if c.MaxConns == 0 {
		c.MaxConns = DefaultMaxConns
	}
	if c.ConnTimeout == 0 {
		c.ConnTimeout = DefaultConnTimeout
	}
}

func (c *Config) validate() error {
	if c == nil {
		return errors.New("postgres: nil config")
	}
	if strings.TrimSpace(c.DSN) == "" {
		return errors.New("postgres: DSN is required (set GATEWAY_POSTGRES_DSN)")
	}
	if strings.TrimSpace(c.ProjectID) == "" {
		return errors.New("postgres: ProjectID is required")
	}
	return nil
}
