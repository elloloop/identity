package main

import (
	"net"
	"net/http"
	"sync"
)

// unusedConns tracks a server's connections that have not sent a byte of a
// request, so that shutdown can close them at once. http.Server.Shutdown
// waits up to five seconds for such a connection before it counts it idle,
// though it has nothing to drain: a load balancer's TCP health check, or a
// client that opened a connection it never used, would otherwise hold every
// shutdown for that long.
type unusedConns struct {
	mu    sync.Mutex
	conns map[net.Conn]struct{}
}

func newUnusedConns() *unusedConns {
	return &unusedConns{conns: make(map[net.Conn]struct{})}
}

// track is the server's ConnState hook: a connection is unused while it is
// new, and stops being so at its first byte, or when it closes.
func (u *unusedConns) track(c net.Conn, state http.ConnState) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if state == http.StateNew {
		u.conns[c] = struct{}{}
		return
	}
	delete(u.conns, c)
}

// closeAll closes every connection that has not sent a byte. Called once the
// server has stopped accepting, it leaves the connections with a request in
// flight to Shutdown to drain.
func (u *unusedConns) closeAll() {
	u.mu.Lock()
	defer u.mu.Unlock()
	for c := range u.conns {
		_ = c.Close()
		delete(u.conns, c)
	}
}

// shutdownClosingUnused has server close, when its Shutdown begins and it
// has stopped accepting, every connection that has not sent a byte.
func shutdownClosingUnused(server *http.Server) {
	unused := newUnusedConns()
	server.ConnState = unused.track
	server.RegisterOnShutdown(unused.closeAll)
}
