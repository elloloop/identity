package postgres

import "github.com/elloloop/identity/internal/store"

// Store returns the new stores' way to the same database: one pool, and one transaction where the two meet.
func (r *pgRepository) Store() *store.DB { return store.New(r.pool.inner) }
