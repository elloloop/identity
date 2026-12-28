package app

import (
	"context"

	"github.com/elloloop/identity/internal/store"
)

// dbProbe says whether the server can take requests: only while its database answers. A load balancer asks at every
// look, so it is one round trip and reads nothing.
type dbProbe struct{ db *store.DB }

// Ready asks the database for an answer.
func (p dbProbe) Ready(ctx context.Context) error { return p.db.Ping(ctx) }
