//go:build e2e || load

package ways

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/refusal"
)

// stepsNeeded are the steps a refusal of the tests names.
var stepsNeeded = []*pb.ProofStep{{AnyOf: []*pb.WayOption{{Way: pb.Way_WAY_PASSKEY}}}}

// refusedWith is a refusal as a handler returns it.
func refusedWith(t *testing.T, code connect.Code, says string, details ...proto.Message) error {
	t.Helper()
	err := connect.NewError(code, errors.New(says))
	for _, d := range details {
		detail, wrong := connect.NewErrorDetail(d)
		require.NoError(t, wrong)
		err.AddDetail(detail)
	}
	return err
}

func TestTryTellsARefusalFromAnAnswer(t *testing.T) {
	t.Parallel()
	needed := &pb.MoreProofNeededDetails{Steps: stepsNeeded}
	var both sync.WaitGroup
	both.Add(2)
	together := func() {
		both.Done()
		both.Wait()
	}
	w := worldOf(t, 1, map[string]worldAnswer{
		"answered": {config: "{}"},
		"refused": {
			err:     refusedWith(t, connect.CodeFailedPrecondition, "Prove more first.", needed),
			message: refusal.MsgRPC, reasons: []refusal.Reason{refusal.EntryMoreProof},
		},
		"one of two": {
			err: refusedWith(t, connect.CodeFailedPrecondition, "Prove more first."), meet: together,
			message: refusal.MsgRPC, reasons: []refusal.Reason{refusal.EntryMoreProof},
		},
		"the other": {
			err: refusedWith(t, connect.CodePermissionDenied, "Not here."), meet: together,
			message: refusal.MsgRPC, reasons: []refusal.Reason{refusal.AccountUnknown},
		},
		"unwritten": {err: refusedWith(t, connect.CodeInternal, "Something broke.")},
	})
	calls := worldClient(w, "auth.harbour.example", nil)

	t.Run("answered", func(t *testing.T) {
		res, refused := Try(w, calls.GetProjectConfig, worldAsks("answered"))
		require.Nil(t, refused)
		assert.Equal(t, "{}", res.GetConfigJson())
	})
	t.Run("refused by the service with a detail", func(t *testing.T) {
		res, refused := Try(w, calls.GetProjectConfig, worldAsks("refused"))
		assert.Nil(t, res)
		require.NotNil(t, refused)
		assert.Equal(t, connect.CodeFailedPrecondition, refused.Code)
		assert.Equal(t, refusal.EntryMoreProof, refused.Reason)
		assert.Equal(t, "Prove more first.", refused.Says)
		assert.True(t, proto.Equal(needed, refused.Detail), "the detail is %v", refused.Detail)
	})
	t.Run("refused before any handler", func(t *testing.T) {
		_, refused := Try(w, worldClient(w, worldRefusesAll, nil).GetProjectConfig, worldAsks("answered"))
		require.NotNil(t, refused)
		assert.Equal(t, connect.CodeUnauthenticated, refused.Code)
		assert.Equal(t, refusal.MissingBearer, refused.Reason)
		assert.Nil(t, refused.Detail)
	})
	t.Run("refused with no line in the log", func(t *testing.T) {
		_, refused := Try(w, calls.GetProjectConfig, worldAsks("unwritten"))
		require.NotNil(t, refused)
		assert.Equal(t, connect.CodeInternal, refused.Code)
		assert.Empty(t, refused.Reason)
	})
	t.Run("two refused at the same moment", func(t *testing.T) {
		projects := []string{"one of two", "the other"}
		reasons := AtOnce(w, 2, func(i int) refusal.Reason {
			_, refused := Try(w, calls.GetProjectConfig, worldAsks(projects[i]))
			if refused == nil {
				return "it was answered"
			}
			return refused.Reason
		})
		assert.Equal(t, []refusal.Reason{refusal.EntryMoreProof, refusal.AccountUnknown}, reasons)
	})
	t.Run("nobody listens", func(t *testing.T) {
		w.nodes[0].http.Close()
		_, refused := Try(w, calls.GetProjectConfig, worldAsks("answered"))
		require.NotNil(t, refused)
		assert.Equal(t, connect.CodeUnavailable, refused.Code)
		assert.Empty(t, refused.Reason)
	})
}

func TestRefusedWantsTheCodeAndTheReason(t *testing.T) {
	t.Parallel()
	denied := func(says string) worldAnswer {
		return worldAnswer{
			err:     refusedWith(t, connect.CodePermissionDenied, says),
			message: refusal.MsgRPC, reasons: []refusal.Reason{refusal.EntryMoreProof},
		}
	}
	tests := map[string]struct {
		answer worldAnswer
		code   connect.Code
		reason refusal.Reason
		wrong  string
	}{
		"both right":              {denied("Prove more first."), connect.CodePermissionDenied, refusal.EntryMoreProof, ""},
		"another code":            {denied("Prove more first."), connect.CodeNotFound, refusal.EntryMoreProof, "must be with not_found"},
		"another reason":          {denied("Prove more first."), connect.CodePermissionDenied, refusal.AccountUnknown, "was refused with permission_denied"},
		"an answer instead":       {worldAnswer{config: "{}"}, connect.CodePermissionDenied, refusal.EntryMoreProof, "and was answered"},
		"no sentence":             {denied(""), connect.CodePermissionDenied, refusal.EntryMoreProof, "and no sentence"},
		"the reason in the words": {denied("Refused: " + string(refusal.EntryMoreProof)), connect.CodePermissionDenied, refusal.EntryMoreProof, "tells its caller"},
		"somebody's address":      {denied("Ask bob@acme.example."), connect.CodePermissionDenied, refusal.EntryMoreProof, `tells its caller "bob@acme.example"`},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := worldOf(t, 1, map[string]worldAnswer{"project": test.answer})
			calls := worldClient(w, "auth.harbour.example", nil)
			own := failing(t, func(own *worldT) {
				w.T = own
				refused := Refused(w, calls.GetProjectConfig, worldAsks("project"), test.code, test.reason)
				assert.Equal(t, refusal.EntryMoreProof, refused.Reason)
			})
			if test.wrong == "" {
				assert.Empty(t, own.told())
				return
			}
			assert.Contains(t, own.told(), test.wrong)
		})
	}
}

func TestDoWantsAnAnswer(t *testing.T) {
	t.Parallel()
	w := worldOf(t, 1, map[string]worldAnswer{
		"answered": {config: "{}"},
		"refused": {
			err:     refusedWith(t, connect.CodePermissionDenied, "Prove more first."),
			message: refusal.MsgRPC, reasons: []refusal.Reason{refusal.EntryMoreProof},
		},
	})
	calls := worldClient(w, "auth.harbour.example", nil)
	own := failing(t, func(own *worldT) {
		w.T = own
		assert.Equal(t, "{}", Do(w, calls.GetProjectConfig, worldAsks("answered")).GetConfigJson())
		assert.False(t, own.Failed())
		Do(w, calls.GetProjectConfig, worldAsks("refused"))
		assert.Fail(t, "a refusal must end the test")
	})
	for _, text := range []string{"GetProjectConfigRequest", "permission_denied", "Prove more first.", string(refusal.EntryMoreProof)} {
		assert.Contains(t, own.told(), text)
	}
}

func TestARefusalTellsNothingItsCallerDidNotSend(t *testing.T) {
	t.Parallel()
	const id = "0195e6a2-8c1f-7d3e-9b4a-2f6c8d0e1a35"
	tests := map[string]struct {
		says, sent, told string
	}{
		"a plain sentence":            {"This code is over. Ask for another.", "", ""},
		"an address they typed":       {"Alice@Acme.example is taken.", `address:"alice@acme.example"`, ""},
		"an address they did not":     {"It belongs to bob@acme.example.", `address:"alice@acme.example"`, "bob@acme.example"},
		"a number they did not send":  {"Sent to +15550123456.", "", "+15550123456"},
		"an id they did not send":     {"The account " + id + " has it.", "", id},
		"an id they sent":             {"There is no " + id + ".", `id:"` + id + `"`, ""},
		"a short number, such as 100": {"At most 100 may wait.", "", ""},
		"the code of the reason":      {"Refused with entry_more_proof.", "", "entry_more_proof"},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			refused := &Refusal{Reason: "entry_more_proof", Says: test.says}
			assert.Equal(t, test.told, toldTooMuch(refused, test.sent))
		})
	}
	t.Run("a reason of one word", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, toldTooMuch(&Refusal{Reason: "malformed", Says: "The request is malformed."}, ""))
	})
}

func TestStepsReadsWhatIsMissing(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		detail proto.Message
		want   []*pb.ProofStep
	}{
		"more proof is needed": {&pb.MoreProofNeededDetails{Steps: stepsNeeded}, stepsNeeded},
		"a name is held":       {&pb.IdentifierHeldDetails{Steps: stepsNeeded}, stepsNeeded},
		"another detail":       {&pb.CodeSent{Digits: 6}, nil},
		"none":                 {nil, nil},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			Equal(t, "the steps", (&Refusal{Detail: test.detail}).Steps(), test.want)
		})
	}
}

func TestAlikeSeesWhatACallerSees(t *testing.T) {
	t.Parallel()
	one := Refusal{Code: connect.CodeNotFound, Says: "Not here.", Detail: &pb.CodeSent{Digits: 6}}
	tests := map[string]struct {
		change func(*Refusal)
		alike  bool
	}{
		"the same":         {func(*Refusal) {}, true},
		"another reason":   {func(r *Refusal) { r.Reason = refusal.AccountUnknown }, true},
		"another code":     {func(r *Refusal) { r.Code = connect.CodeInternal }, false},
		"another sentence": {func(r *Refusal) { r.Says = "Not there." }, false},
		"another detail":   {func(r *Refusal) { r.Detail = &pb.CodeSent{Digits: 8} }, false},
		"no detail":        {func(r *Refusal) { r.Detail = nil }, false},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			other := one
			test.change(&other)
			assert.Equal(t, test.alike, one.Alike(&other))
		})
	}
}

// settleQueue is work that waits for whichever server takes it first.
type settleQueue struct {
	mu   sync.Mutex
	due  []string
	done []string
	// causes is what a piece of work leaves to do.
	causes map[string][]string
}

// one does one piece of what is due.
func (q *settleQueue) one(context.Context) (int, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.due) == 0 {
		return 0, nil
	}
	work := q.due[0]
	q.due = append(q.due[1:], q.causes[work]...)
	q.done = append(q.done, work)
	return 1, nil
}

func TestSettleRunsUntilNothingIsDue(t *testing.T) {
	t.Parallel()
	type work = func(context.Context) (int, error)
	t.Run("nothing is due", func(t *testing.T) {
		t.Parallel()
		q := &settleQueue{}
		settle(t, []work{q.one})
		assert.Empty(t, q.done)
	})
	t.Run("a mail causes an event", func(t *testing.T) {
		t.Parallel()
		q := &settleQueue{due: []string{"mail"}, causes: map[string][]string{"mail": {"event"}, "event": {"app"}}}
		settle(t, []work{q.one})
		assert.Equal(t, []string{"mail", "event", "app"}, q.done)
	})
	t.Run("a send that failed waits for its next try", func(t *testing.T) {
		t.Parallel()
		tries := 0
		settle(t, []work{func(context.Context) (int, error) {
			tries++
			if tries == 1 {
				return 1, nil // It was tried, and is due again later.
			}
			return 0, nil
		}})
		assert.Equal(t, 2, tries, "one round that tried it and one that found nothing")
	})
	t.Run("work without an end", func(t *testing.T) {
		t.Parallel()
		q := &settleQueue{due: []string{"mail"}, causes: map[string][]string{"mail": {"mail"}}}
		own := failing(t, func(own *worldT) { settle(own, []work{q.one}) })
		assert.Contains(t, own.told(), "something makes work for itself")
		assert.Len(t, q.done, maxRounds)
	})
	t.Run("work that breaks", func(t *testing.T) {
		t.Parallel()
		own := failing(t, func(own *worldT) {
			settle(own, []work{func(context.Context) (int, error) { return 0, errors.New("no database") }})
		})
		assert.Contains(t, own.told(), "no database")
	})
	t.Run("two servers share it", func(t *testing.T) {
		t.Parallel()
		q := &settleQueue{due: []string{"a", "b", "c", "d", "e"}}
		var one, other int
		counted := func(n *int) work {
			return func(ctx context.Context) (int, error) {
				did, err := q.one(ctx)
				*n += did
				return did, err
			}
		}
		settle(t, []work{counted(&one), counted(&other)})
		slices.Sort(q.done)
		assert.Equal(t, []string{"a", "b", "c", "d", "e"}, q.done, "each once")
		assert.Positive(t, one)
		assert.Positive(t, other)
	})
}
