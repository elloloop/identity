//go:build e2e || load

package ways

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
)

// worldT is the test of a World in which something goes wrong. It keeps what it is told and fails nothing else.
type worldT struct {
	testing.TB
	mu     sync.Mutex
	failed bool
	// wrong are the failures, and printed is what was only logged.
	wrong, printed []string
}

// failing runs do with a test of its own, which it may end, and returns that test.
func failing(t *testing.T, do func(own *worldT)) *worldT {
	t.Helper()
	own := &worldT{TB: t}
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		do(own)
	}()
	<-ended
	return own
}

func (t *worldT) Helper() {}

func (t *worldT) tell(text string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.failed = true
	t.wrong = append(t.wrong, text)
}

func (t *worldT) Error(args ...any)                 { t.tell(fmt.Sprintln(args...)) }
func (t *worldT) Errorf(format string, args ...any) { t.tell(fmt.Sprintf(format, args...)) }

func (t *worldT) Fatal(args ...any) {
	t.tell(fmt.Sprintln(args...))
	runtime.Goexit()
}

func (t *worldT) Fatalf(format string, args ...any) {
	t.tell(fmt.Sprintf(format, args...))
	runtime.Goexit()
}

func (t *worldT) Log(args ...any)                 { t.print(fmt.Sprintln(args...)) }
func (t *worldT) Logf(format string, args ...any) { t.print(fmt.Sprintf(format, args...)) }

func (t *worldT) print(text string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.printed = append(t.printed, text)
}

func (t *worldT) Failed() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.failed
}

// told is everything the test was told is wrong.
func (t *worldT) told() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.Join(t.wrong, "\n")
}

// logged is everything else it was told.
func (t *worldT) logged() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.Join(t.printed, "\n")
}

// worldAnswer is what a worldService does with the calls for one project.
type worldAnswer struct {
	config string
	err    error
	// meet, where it is set, is called before the answer.
	meet func()
	// message and reasons are the lines of the refusal: none, one, or by mistake several.
	message string
	reasons []refusal.Reason
}

// worldService stands for the service where a test says what it answers. It answers GetProjectConfig by the project
// that is asked for, and writes the lines the real one does.
type worldService struct {
	identityv1connect.UnimplementedIdentityServiceHandler
	log     *zap.Logger
	answers map[string]worldAnswer
	// name is in the header worldServedBy of every answer.
	name string
}

const worldServedBy = "Served-By"

func (s *worldService) GetProjectConfig(_ context.Context, r *connect.Request[pb.GetProjectConfigRequest]) (*connect.Response[pb.GetProjectConfigResponse], error) {
	answer := s.answers[r.Msg.GetProjectId()]
	if answer.meet != nil {
		answer.meet()
	}
	s.write(worldTrace(r.Header()), answer)
	if answer.err != nil {
		return nil, answer.err
	}
	return connect.NewResponse(&pb.GetProjectConfigResponse{ConfigJson: answer.config}), nil
}

func (s *worldService) write(trace string, answer worldAnswer) {
	for _, reason := range answer.reasons {
		s.log.Info(answer.message, zap.String(observability.TraceIDLogField, trace), zap.String("reason", string(reason)))
	}
}

// worldTrace is the trace id a caller sent.
func worldTrace(h http.Header) string {
	parts := strings.Split(h.Get("Traceparent"), "-")
	if len(parts) != 4 {
		return ""
	}
	return parts[1]
}

// worldRefusesAll is the host whose calls are all refused before any handler.
const worldRefusesAll = "refused.example"

// handler is the service with what stands before it, which writes the last line of every call after its answer.
func (s *worldService) handler() http.Handler {
	_, calls := identityv1connect.NewIdentityServiceHandler(s)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(worldServedBy, s.name)
		trace := worldTrace(r.Header)
		if r.Host == worldRefusesAll {
			s.write(trace, worldAnswer{message: refusal.MsgAuth, reasons: []refusal.Reason{refusal.MissingBearer}})
			http.Error(w, "no token", http.StatusUnauthorized)
		} else {
			calls.ServeHTTP(w, r)
		}
		s.log.Info("request", zap.String(observability.TraceIDLogField, trace))
	})
}

// worldOf is a World whose services are stand-ins that answer like this, on as many servers as asked for.
func worldOf(t *testing.T, servers int, answers map[string]worldAnswer) *World {
	t.Helper()
	w := &World{T: t, Clock: newClock(), Log: newLog(t)}
	for i := range servers {
		s := &worldService{log: zap.New(w.Log.core), answers: answers, name: strconv.Itoa(i)}
		w.nodes = append(w.nodes, worldNode(t, w, s.handler()))
	}
	return w
}

// worldNode is one server of a World that answers with handler.
func worldNode(t *testing.T, w *World, handler http.Handler) *Node {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	return &Node{w: w, http: server}
}

// worldClient calls the services of a World at a host, as a device or, with nil, as nobody.
func worldClient(w *World, host string, d *Device) Client {
	return identityv1connect.NewIdentityServiceClient(&http.Client{Transport: w.transport(d)}, "https://"+host)
}

func worldAsks(project string) *pb.GetProjectConfigRequest {
	return &pb.GetProjectConfigRequest{ProjectId: project}
}
