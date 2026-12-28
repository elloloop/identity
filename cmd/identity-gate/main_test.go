package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/apps/appgate"
)

// gateSecret is the secret of the one tool of these tests.
const gateSecret = "kept-secret-of-reports"

// gateKey is the text of a key file.
func gateKey() string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)) }

// gateSettings writes the settings of a gate with one tool, and the files they name, into a directory of their own. It
// returns the path of the settings. service is where the identity service is.
func gateSettings(t *testing.T, listen, service string) string {
	t.Helper()
	dir := t.TempDir()
	settings, err := json.Marshal(appgate.Config{
		Listen: listen, Issuer: service + "/oidc", API: service, KeyFile: filepath.Join(dir, "key"), NetworkHeader: "X-Real-Ip",
		Tools: []appgate.Tool{{
			Name: "reports", Origin: "https://reports.example.com", ClientID: "oidc_reports", SecretFile: filepath.Join(dir, "reports"),
			Headers: appgate.Headers{User: "X-User"}, Redirects: true,
		}},
	})
	require.NoError(t, err)
	for name, text := range map[string]string{"gate.json": string(settings), "key": gateKey(), "reports": gateSecret} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600))
	}
	return filepath.Join(dir, "gate.json")
}

// gateListener is a listener that says when it takes no new connection.
type gateListener struct {
	net.Listener
	once   sync.Once
	closed chan struct{}
}

func (l *gateListener) Close() error {
	err := l.Listener.Close()
	l.once.Do(func() { close(l.closed) })
	return err
}

// gateRunning is the program while it runs.
type gateRunning struct {
	address string
	closed  <-chan struct{}
	stop    context.CancelFunc
	ended   <-chan error
	logs    *observer.ObservedLogs
}

// startGate runs the program before an identity service, on a port that is free.
func startGate(t *testing.T, service string) *gateRunning {
	t.Helper()
	settings := gateSettings(t, "127.0.0.1:0", service)
	core, logs := observer.New(zapcore.InfoLevel)
	ctx, stop := context.WithCancel(t.Context())
	t.Cleanup(stop)
	listening, ended := make(chan *gateListener, 1), make(chan error, 1)
	listen := func(network, address string) (net.Listener, error) {
		inner, err := net.Listen(network, address)
		if err != nil {
			return nil, err
		}
		listener := &gateListener{Listener: inner, closed: make(chan struct{})}
		listening <- listener
		return listener, nil
	}
	go func() { ended <- run(ctx, []string{settings}, listen, zap.New(core)) }()
	select {
	case listener := <-listening:
		return &gateRunning{address: listener.Addr().String(), closed: listener.closed, stop: stop, ended: ended, logs: logs}
	case err := <-ended:
		require.FailNow(t, "it ended before it listened", "%v", err)
		return nil
	}
}

// gateAnswer is what a gate answered.
type gateAnswer struct {
	status   int
	location string
	err      error
}

// gets asks the gate for one path as a proxy does, and goes to no address it is told.
func (g *gateRunning) gets(path string) gateAnswer {
	client := &http.Client{
		Transport:     &http.Transport{DisableKeepAlives: true},
		Timeout:       time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Get("http://" + g.address + path)
	if err != nil {
		return gateAnswer{err: err}
	}
	defer func() { _ = resp.Body.Close() }()
	return gateAnswer{status: resp.StatusCode, location: resp.Header.Get("Location")}
}

func TestRun(t *testing.T) {
	t.Parallel()
	const away = "http://127.0.0.1:1"
	neverListens := func(string, string) (net.Listener, error) {
		t.Error("it listens")
		return nil, net.ErrClosed
	}

	for name, args := range map[string][]string{"no argument": nil, "two": {"gate.json", "gate.json"}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			require.ErrorIs(t, run(t.Context(), args, neverListens, zap.NewNop()), errUsage)
		})
	}

	for name, tt := range map[string]struct {
		change func(dir string) error
		says   string
	}{
		"no such file":        {func(dir string) error { return os.Remove(filepath.Join(dir, "gate.json")) }, "the settings of the gate"},
		"no file of a secret": {func(dir string) error { return os.Remove(filepath.Join(dir, "reports")) }, "tool reports: secret_file"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			settings := gateSettings(t, "127.0.0.1:0", away)
			require.NoError(t, tt.change(filepath.Dir(settings)))
			err := run(t.Context(), []string{settings}, neverListens, zap.NewNop())
			require.ErrorIs(t, err, fs.ErrNotExist)
			require.ErrorContains(t, err, tt.says)
			assert.NotContains(t, err.Error(), gateKey())
			assert.NotContains(t, err.Error(), gateSecret)
		})
	}

	t.Run("a key that is none", func(t *testing.T) {
		t.Parallel()
		settings := gateSettings(t, "127.0.0.1:0", away)
		require.NoError(t, os.WriteFile(filepath.Join(filepath.Dir(settings), "key"), []byte(gateSecret), 0o600))
		err := run(t.Context(), []string{settings}, neverListens, zap.NewNop())
		require.ErrorContains(t, err, "key_file")
		assert.NotContains(t, err.Error(), gateSecret)
	})

	t.Run("it answers its health address while the service is away", func(t *testing.T) {
		t.Parallel()
		gate := startGate(t, away)
		said := gate.gets("/healthz")
		require.NoError(t, said.err)
		assert.Equal(t, http.StatusOK, said.status)

		gate.stop()
		require.NoError(t, <-gate.ended)
		lines := gate.logs.FilterMessage("identity_gate_listening").All()
		require.Len(t, lines, 1)
		assert.Equal(t, map[string]any{"address": gate.address, "tools": int64(1)}, lines[0].ContextMap())
	})

	t.Run("it ends with a request in hand", func(t *testing.T) {
		t.Parallel()
		asked, may := make(chan struct{}, 1), make(chan struct{})
		service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			asked <- struct{}{}
			select {
			case <-may:
			case <-r.Context().Done():
				return
			}
			here := "http://" + r.Host
			w.Header().Set("Content-Type", "application/json")
			assert.NoError(t, json.NewEncoder(w).Encode(map[string]string{
				"issuer": here + "/oidc", "authorization_endpoint": here + "/oidc/sign-in", "token_endpoint": here + "/oidc/token",
				"end_session_endpoint": here + "/oidc/sign-out", "jwks_uri": here + "/keys",
			}))
		}))
		t.Cleanup(service.Close)
		gate := startGate(t, service.URL)
		answers := make(chan gateAnswer, 1)
		go func() { answers <- gate.gets("/.gate/reports/start?back=/") }()
		<-asked

		gate.stop()
		<-gate.closed
		close(may)
		said := <-answers
		require.NoError(t, said.err)
		assert.Equal(t, http.StatusFound, said.status)
		assert.Contains(t, said.location, service.URL+"/oidc/sign-in?")
		require.NoError(t, <-gate.ended)
		assert.Zero(t, gate.logs.FilterMessage("identity_gate_cut_off_requests").Len())
	})

	t.Run("the address is taken", func(t *testing.T) {
		t.Parallel()
		other, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = other.Close() })
		settings := gateSettings(t, other.Addr().String(), away)
		require.ErrorIs(t, run(t.Context(), []string{settings}, net.Listen, zap.NewNop()), syscall.EADDRINUSE)
	})

	t.Run("its listener fails", func(t *testing.T) {
		t.Parallel()
		fails := func(network, address string) (net.Listener, error) {
			listener, err := net.Listen(network, address)
			if err != nil {
				return nil, err
			}
			return listener, listener.Close()
		}
		require.ErrorIs(t, run(t.Context(), []string{gateSettings(t, "127.0.0.1:0", away)}, fails, zap.NewNop()), net.ErrClosed)
	})
}

// gateWire is a listener with one connection.
type gateWire struct {
	connection chan net.Conn
	once       sync.Once
	closed     chan struct{}
}

func (l *gateWire) Accept() (net.Conn, error) {
	select {
	case connection := <-l.connection:
		return connection, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *gateWire) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *gateWire) Addr() net.Addr { return &net.TCPAddr{} }

// A request that never ends does not keep the program: it is cut off when its time is over.
func TestEndCutsOff(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		inHand := make(chan struct{})
		server := &http.Server{
			ReadHeaderTimeout: time.Second,
			Handler: http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				close(inHand)
				<-r.Context().Done()
			}),
		}
		wire := &gateWire{connection: make(chan net.Conn, 1), closed: make(chan struct{})}
		served := make(chan error, 1)
		go func() { served <- server.Serve(wire) }()
		proxy, gate := net.Pipe()
		wire.connection <- gate
		_, err := io.WriteString(proxy, "GET / HTTP/1.1\r\nHost: gate\r\n\r\n")
		require.NoError(t, err)
		<-inHand

		core, logs := observer.New(zapcore.InfoLevel)
		stopped, stop := context.WithCancel(t.Context())
		stop()
		began := time.Now()
		end(stopped, server, zap.New(core))
		assert.Equal(t, endsIn, time.Since(began))
		assert.Equal(t, 1, logs.FilterMessage("identity_gate_cut_off_requests").Len())
		require.ErrorIs(t, <-served, http.ErrServerClosed)
		_, err = proxy.Read(make([]byte, 1))
		require.ErrorIs(t, err, io.EOF)
		require.NoError(t, proxy.Close())
	})
}
