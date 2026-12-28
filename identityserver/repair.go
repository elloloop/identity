package identityserver

import (
	"context"
	"errors"
)

// DrainEvents delivers the webhook events this Server has queued, retrying as
// its worker does, until none is left or ctx ends, and returns how many were
// not delivered yet. A serving process does not need it: Start's worker delivers. With webhooks off it returns 0 at
// once.
func (s *Server) DrainEvents(ctx context.Context) (int, error) {
	if s.built == nil {
		return 0, errors.New("identityserver: DrainEvents on a server New did not build")
	}
	return s.built.DrainEvents(ctx)
}
