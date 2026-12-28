package identityserver

import "context"

// Work does everything that is due by the clock now, once, and says how much that was. A server whose timers run needs
// no call of it. One started with Options.ByHand does nothing by itself: whoever calls Work until it says 0 has
// nothing left that is due.
func (s *Server) Work(ctx context.Context) (int, error) { return s.built.Work(ctx) }
