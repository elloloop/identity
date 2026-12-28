// Command embedded shows how a host program mounts identity into its own
// Go server instead of running the dedicated container. It builds one
// identityserver.Server and exposes it on both surfaces:
//
//   - a native *grpc.Server, alongside the host's own gRPC services, and
//   - an http.ServeMux, alongside the host's own HTTP routes.
//
// It keeps everything in the Postgres database that GATEWAY_POSTGRES_DSN
// names, and makes its tables when it starts. Run it with the database of
// this repository's docker-compose.yml:
//
//	docker compose up -d --wait postgres
//	export GATEWAY_POSTGRES_DSN='postgres://identity:identity@localhost:5432/identity?sslmode=disable'
//	go run ./examples/embedded
//
// A real deployment sets the rest of the GATEWAY_* config as well, uses
// identityserver.OptionsFromEnv, and runs `identity migrate` as a step before
// the start.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"go.uber.org/zap"
	"google.golang.org/grpc"

	"github.com/elloloop/identity/identityserver"
)

func main() {
	httpAt := flag.String("http", "127.0.0.1:8080", "where HTTP is served")
	grpcAt := flag.String("grpc", "127.0.0.1:8090", "where native gRPC is served")
	flag.Parse()
	if err := run(*httpAt, *grpcAt); err != nil {
		log.Fatal(err)
	}
}

func run(httpAt, grpcAt string) error {
	database := os.Getenv("GATEWAY_POSTGRES_DSN")
	if database == "" {
		return errors.New("set GATEWAY_POSTGRES_DSN to the address of a Postgres database")
	}
	logger, err := zap.NewDevelopment()
	if err != nil {
		return err
	}
	defer func() { _ = logger.Sync() }()

	ctx := context.Background()

	// Programmatic Options. A host that is already env-driven can call
	// identityserver.OptionsFromEnv() instead and tweak individual fields.
	opts := identityserver.Options{
		Logger: logger,
		Config: identityserver.Config{ // #nosec G101 -- passkey relying-party settings are public WebAuthn metadata.
			PostgresDSN:         database,
			PostgresAutoMigrate: true,
			// Seals the secrets of each project. A key for the demo alone: make a real one with openssl rand -base64 32.
			ProjectSecretsKey:          "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
			DefaultTenantID:            "demo",
			AuthAllowLocal:             true,
			PasswordSignupEnabled:      true,
			AllowedOrigins:             "http://localhost:8080",
			JWTExpirySeconds:           900,
			RefreshExpirySeconds:       604800,
			LoginMaxFailedAttempts:     5,
			LoginLockoutSeconds:        900,
			PasskeyRPID:                "localhost",
			PasskeyRPName:              "Embedded Demo",
			PasskeyOrigin:              "http://localhost:8080",
			QRLoginExpirySeconds:       300,
			PasswordResetExpirySeconds: 3600,
			ProjectLookJSON:            `{"name":"Embedded Demo","link_base":"http://localhost:8080"}`,
		},
	}

	srv, err := identityserver.New(ctx, opts)
	if err != nil {
		return fmt.Errorf("identityserver.New: %w", err)
	}
	if err := srv.Start(ctx); err != nil {
		return fmt.Errorf("identityserver.Start: %w", err)
	}
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			logger.Error("identity_shutdown_error", zap.Error(err))
		}
	}()

	// ── Surface 1: native gRPC, on the host's own *grpc.Server ──────────
	grpcSrv := grpc.NewServer()
	srv.RegisterGRPC(grpcSrv)
	// The host registers its own services here too:
	//   myservicepb.RegisterMyServiceServer(grpcSrv, myImpl)

	grpcLis, err := net.Listen("tcp", grpcAt)
	if err != nil {
		return fmt.Errorf("grpc listen: %w", err)
	}
	grpcErr := make(chan error, 1)
	go func() {
		logger.Info("grpc_listening", zap.String("addr", grpcLis.Addr().String()))
		grpcErr <- grpcSrv.Serve(grpcLis)
	}()

	// ── Surface 2: HTTP (Connect / gRPC-Web / gRPC), on the host's mux ──
	mux := http.NewServeMux()
	mux.Handle("/", srv.Handler())
	// The host adds its own routes alongside identity's:
	//   mux.HandleFunc("/healthz", myHealth)

	// Unencrypted HTTP/2 (h2c) lets the demo serve gRPC over plaintext;
	// a production host terminates TLS (or sits behind a proxy that
	// does) and removes the SetUnencryptedHTTP2 call. The Protocols
	// field (Go 1.24+) replaces the older golang.org/x/net/http2/h2c
	// wrapper, which was deprecated in x/net v0.55+.
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	httpSrv := &http.Server{
		Addr:              httpAt,
		Handler:           mux,
		Protocols:         protocols,
		ReadHeaderTimeout: 10 * time.Second,
	}
	httpErr := make(chan error, 1)
	go func() {
		logger.Info("http_listening", zap.String("addr", httpSrv.Addr))
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			httpErr <- err
		}
	}()

	// ── Graceful shutdown ───────────────────────────────────────────────
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	select {
	case sig := <-sigCh:
		logger.Info("shutting_down", zap.String("signal", sig.String()))
	case err := <-grpcErr:
		return fmt.Errorf("grpc serve: %w", err)
	case err := <-httpErr:
		return fmt.Errorf("http serve: %w", err)
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	grpcSrv.GracefulStop()
	return httpSrv.Shutdown(shutdownCtx)
}
