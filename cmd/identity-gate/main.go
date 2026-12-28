// Command identity-gate stands beside a reverse proxy and answers one question for it: may this person open this
// tool? It is for tools that cannot sign anybody in themselves.
//
// It is told in one file which tools there are (internal/apps/appgate.Config), asks the identity service over HTTPS
// alone, and keeps nothing: what it must remember is sealed in the browser's cookie. So as many of it may run as the
// proxy needs, and one that starts again signs nobody out.
package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/apps/appgate"
	"github.com/elloloop/identity/internal/identity"
)

const (
	usage = "usage: identity-gate <settings.json>"
	// asksFor is how long one question to the identity service may take. The proxy holds a person's request meanwhile.
	asksFor = 2 * time.Second
	// endsIn is how long the requests in hand get when it is stopped.
	endsIn = 10 * time.Second
	// keptOpen is how many connections to the identity service stay open between two questions.
	keptOpen = 100
	// most is the longest header, and the longest body, that is read. What a browser carries for a tool is well under it.
	most = 64 << 10
)

// errUsage says that it was started without its file.
var errUsage = errors.New(usage)

func main() {
	log, err := zap.NewProduction()
	if err != nil {
		fmt.Fprintf(os.Stderr, "identity-gate: build the logger: %v\n", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	err = run(ctx, os.Args[1:], net.Listen, log)
	stop()
	if err != nil {
		log.Error("identity_gate_stopped", zap.Error(err))
	}
	_ = log.Sync()
	switch {
	case errors.Is(err, errUsage):
		os.Exit(2)
	case err != nil:
		os.Exit(1)
	}
}

// run answers the proxy until ctx ends, which is a clean end and no error. args is the path of the settings alone.
func run(ctx context.Context, args []string, listen func(network, address string) (net.Listener, error), log *zap.Logger) error {
	if len(args) != 1 {
		return errUsage
	}
	config, key, err := appgate.ReadConfig(args[0])
	if err != nil {
		return err
	}
	service := appgate.NewRemote(config.Issuer, config.API, newClient(), identity.NowMs)
	gate, err := appgate.New(config, key, service, log, identity.NowMs)
	if err != nil {
		return err
	}
	listener, err := listen("tcp", config.Listen)
	if err != nil {
		return fmt.Errorf("listening for the proxy: %w", err)
	}
	server := &http.Server{
		Handler:           http.MaxBytesHandler(gate.Handler(), most),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    most,
	}
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	log.Info("identity_gate_listening", zap.Stringer("address", listener.Addr()), zap.Int("tools", len(config.Tools)))
	select {
	case err = <-served:
	case <-ctx.Done():
		end(ctx, server, log)
		err = <-served
	}
	if !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("answering the proxy: %w", err)
	}
	return nil
}

// newClient returns what asks the identity service. All its questions go to one host, to which a client by itself keeps
// no more than two connections open. appgate.NewRemote has it follow no redirect.
func newClient() *http.Client {
	connections := http.DefaultTransport.(*http.Transport).Clone()
	connections.MaxIdleConns, connections.MaxIdleConnsPerHost = keptOpen, keptOpen
	return &http.Client{Transport: connections, Timeout: asksFor}
}

// end takes no new request, and cuts off those that are still in hand when their time is over.
func end(ctx context.Context, server *http.Server, log *zap.Logger) {
	ending, done := context.WithTimeout(context.WithoutCancel(ctx), endsIn)
	defer done()
	if err := server.Shutdown(ending); err != nil {
		log.Warn("identity_gate_cut_off_requests", zap.Error(errors.Join(err, server.Close())))
	}
}
