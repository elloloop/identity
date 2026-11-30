package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// A connection that never sent a byte does not hold shutdown for the five
// seconds http.Server would otherwise wait on it, while a request in flight
// is still drained.
func TestShutdownClosingUnused_DoesNotWaitOnAConnectionThatSentNothing(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	server := &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			<-release
			_, _ = io.WriteString(w, "drained")
		}),
	}
	shutdownClosingUnused(server)
	go func() { _ = server.Serve(listener) }()

	unused, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unused.Close() }()

	inFlight := make(chan string, 1)
	go func() {
		resp, err := http.Get("http://" + listener.Addr().String() + "/")
		if err != nil {
			inFlight <- "error: " + err.Error()
			return
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		inFlight <- string(body)
	}()
	time.Sleep(200 * time.Millisecond) // the request reaches the handler

	go func() {
		time.Sleep(300 * time.Millisecond)
		close(release)
	}()
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("Shutdown took %v; an unused connection held it", took)
	}
	if got := <-inFlight; got != "drained" {
		t.Fatalf("the request in flight got %q, want it drained", got)
	}
}
