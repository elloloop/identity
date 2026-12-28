package repo

import "github.com/elloloop/identity/internal/store"

// Store returns the same database for the stores of internal/store.
func (b *Built) Store() *store.DB { return b.db }
