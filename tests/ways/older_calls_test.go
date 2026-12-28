//go:build e2e

package ways

import (
	"fmt"
	"maps"
	"slices"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoregistry"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
)

// olderCallsCount is how many calls from before the service still answers.
const olderCallsCount = 24

// TestEachOlderCallKeepsTheRulesOfTheNewerOne tells the stories of every call from before twice: with an app from
// before, and with a newer one. Whatever the one may do the other may, and what is refused to the one is refused to the
// other. The same accounts, names and sessions are there afterwards. Only the words are others: an app from before is
// told what it always was.
func TestEachOlderCallKeepsTheRulesOfTheNewerOne(t *testing.T) {
	t.Parallel()
	calls, rows := olderCallsListed(), olderCallsRows()
	Equal(t, "how many calls from before there are", len(calls), olderCallsCount)
	for call := range rows {
		if !slices.Contains(calls, call) {
			t.Errorf("there are stories about %s, and it is no call from before", call)
		}
	}

	t.Run("at the door", func(t *testing.T) {
		t.Parallel()
		olderCallsAtTheDoor(t, calls)
	})
	for _, call := range calls {
		t.Run(call, func(t *testing.T) {
			t.Parallel()
			row, told := rows[call]
			if !told || len(row.cases) == 0 {
				t.Fatalf("there is no story about %s", call)
			}
			olderCallsTell(t, call, row)
		})
	}
}

// olderCallsListed are the calls from before, by the table of what each call asks.
func olderCallsListed() []string {
	return slices.DeleteFunc(slices.Sorted(maps.Keys(identity.Asks)), func(call string) bool { return identity.Asks[call].Goes == "" })
}

// olderCallsTold is a refusal as the app reads it.
func olderCallsTold(r *Refusal) olderCallsSaid {
	if r == nil {
		return olderCallsSaid{}
	}
	return olderCallsSaid{Code: r.Code, Says: r.Says}
}

// olderCallsTell tells the stories of one call, one after another in one World, as time goes by for all of it.
func olderCallsTell(t *testing.T, call string, row olderCallsRow) {
	t.Helper()
	w := New(t, row.options...)
	beta := sync.OnceValue(func() *Product { return w.Another("Beta") })
	family := sync.OnceValue(func() *productFamily { return productParent(w, "pat@example.com") })
	for n, one := range row.cases {
		tells := func(older bool, who string) (*olderCallsSide, *Refusal) {
			t.Logf("%s: %s, with %s app", call, one.story, who)
			s := &olderCallsSide{
				w: w, flow: row.flow, older: older, n: n, mark: fmt.Sprintf("newer%02d", n), beta: beta, family: family,
			}
			if older {
				s.mark = fmt.Sprintf("older%02d", n)
			}
			s.flow.ready(s)
			return s, one.does(s)
		}
		before, refused := tells(true, "an older")
		since, refusedToo := tells(false, "a newer")
		olderCallsCompare(t, call, one, before, refused, since, refusedToo)
	}
}

// olderCallsCompare looks whether a story came to the same with both apps.
func olderCallsCompare(
	t *testing.T, call string, one olderCallsCase, before *olderCallsSide, refused *Refusal, since *olderCallsSide, refusedToo *Refusal,
) {
	t.Helper()
	about := func(what string) string { return fmt.Sprintf("%s, %s: %s", call, one.story, what) }
	Equal(t, about("what the older app is told"), olderCallsTold(refused), one.said)
	if refused != nil && !olderCallsKnows(refused.Detail) {
		t.Errorf("%s came with a %T, which no older app can read", about("the refusal"), refused.Detail)
	}
	if same := (refused == nil) == (refusedToo == nil); same == one.unlike {
		t.Errorf("%s: the older app was told %+v, and the newer one %+v", about("whether it is refused"),
			olderCallsTold(refused), olderCallsTold(refusedToo))
	}
	if !one.unlike {
		Equal(t, about("what the person has in the end"), before.opened, since.opened)
	}
	Equal(t, about("what a list shows"), before.alike(before.seen), since.alike(since.seen))
	Equal(t, about("the names and sessions that are kept"), before.state(), since.state())
	if identity.Asks[call].As == "StartProof" {
		Equal(t, about("how many letters came"), before.letters(), since.letters())
	}
}

// olderCallsKnows says whether an app from before can read what comes beside a refusal.
func olderCallsKnows(detail proto.Message) bool {
	switch detail.(type) {
	case nil, *pb.RecoveryHoldDetails, *pb.PasswordChangeRequiredDetails, *pb.DOBRequiredDetails:
		return true
	default:
		return false
	}
}

// olderCallsDoor is somebody whom the service lets make some calls only, whatever is in them.
type olderCallsDoor struct {
	who  string
	from *Device
	// shuts says whether they may not make a call, by its row and by that of the newer one.
	shuts func(older, newer identity.Rule) bool
	// said is what they are told. Without a sentence any will do, but there must be one.
	said olderCallsSaid
	// held says that they are told until when, and that every other call is answered, though nothing is in it.
	held bool
}

// olderCallsDoors are nobody, a child, somebody who got the account back just now, and somebody who signed in long ago.
func olderCallsDoors(w *World) []olderCallsDoor {
	w.T.Helper()
	const back = "alice.back@example.com"
	bob := w.Person("bob@example.com").SignUp()
	laptop := w.Person("alice@example.com").SignUp()
	alice := laptop.Person
	alice.NowReads(back)
	Do(w, laptop.AddIdentifier, &pb.AddIdentifierRequest{
		ProofId: laptop.Shown(alice.Code(back)), Use: pb.IdentifierUse_IDENTIFIER_USE_RECOVERY,
	})
	w.Pass(codeEvery)
	found := alice.Device("Phone")
	found.SignIn(alice.Code(back))
	robin := productParent(w, "pat@example.com").child("robin")
	w.Pass(16 * time.Minute) // So the proof of a sign-in is no longer new.
	for _, d := range []*Device{bob, found, robin} {
		d.Renew()
	}

	return []olderCallsDoor{
		{
			who: "nobody", from: w.Person("nobody@example.com").Device("Phone"),
			shuts: func(_, _ identity.Rule) bool { return true },
			said:  olderCallsSaid{Code: connect.CodeUnauthenticated},
		},
		{
			who: "a child", from: robin,
			shuts: func(_, newer identity.Rule) bool { return newer.NoChild },
			said:  olderCallsSaid{Code: connect.CodePermissionDenied},
		},
		{
			who: "somebody who got the account back just now", from: found, held: true,
			shuts: func(older, _ identity.Rule) bool { return !older.Held },
			said: olderCallsSaid{
				Code: connect.CodeFailedPrecondition,
				Says: "recovery_hold: a recovery email signed in to this account recently; account security changes are held until the hold ends",
			},
		},
		{
			who: "somebody who signed in long ago", from: bob,
			shuts: func(older, _ identity.Rule) bool { return older.Ask == identity.AskOwnSpaceRecent },
			said: olderCallsSaid{
				Code: connect.CodeFailedPrecondition, Says: "reauthentication_required: sign in again to change your recovery settings",
			},
		},
	}
}

// olderCallsAtTheDoor makes every call from before that needs somebody signed in, with nothing in it, as each of those
// who may not make all of them. The newer call shuts them out with the same code, and nobody changes anything.
func olderCallsAtTheDoor(t *testing.T, calls []string) {
	t.Helper()
	w := New(t, append(raceFamily(), Set("recovery_emails.enabled", true))...)
	doors := olderCallsDoors(w)
	before := olderCallsState(w, "%")
	for _, call := range calls {
		older := identity.Asks[call]
		if older.Ask == identity.AskNothing {
			continue
		}
		newer := identity.Asks[older.As]
		for _, door := range doors {
			about := fmt.Sprintf("%s from %s", call, door.who)
			refused := olderCallsKnocks(t, door.from, call)
			if !door.shuts(older, newer) {
				if door.held && refused != nil {
					t.Errorf("%s was refused: %v, %s (%s)", about, refused.Code, refused.Says, refused.Reason)
				}
				continue
			}
			olderCallsShut(t, about, refused, door)
			if newer.Ask == identity.AskNothing {
				continue
			}
			Equal(t, about+": the code the newer call is refused with", olderCallsTold(olderCallsKnocks(t, door.from, older.As)).Code, door.said.Code)
		}
	}
	Equal(t, "what is kept after all these calls", olderCallsState(w, "%"), before)
}

// olderCallsShut looks whether a call was refused in the words an app from before knows.
func olderCallsShut(t *testing.T, about string, refused *Refusal, door olderCallsDoor) {
	t.Helper()
	told, said := olderCallsTold(refused), door.said
	if said.Says == "" && told.Says != "" {
		said.Says = told.Says
	}
	Equal(t, about+": what the app is told", told, said)
	if refused == nil {
		return
	}
	if !olderCallsKnows(refused.Detail) {
		t.Errorf("%s was refused with a %T, which no older app can read", about, refused.Detail)
	}
	if hold, _ := refused.Detail.(*pb.RecoveryHoldDetails); door.held && hold.GetHoldUntil() == 0 {
		t.Errorf("%s was held back, and nobody says until when", about)
	}
}

// olderCallsKnocks makes a call with nothing in it.
func olderCallsKnocks(t *testing.T, from *Device, call string) *Refusal {
	t.Helper()
	kind, err := protoregistry.GlobalTypes.FindMessageByName(attackInput(t, call).FullName())
	if err != nil {
		t.Fatalf("finding the request of %s: %v", call, err)
	}
	nothing := kind.New().Interface()
	_, refused := Try(from.w, attackCall(t, from.Client, call, nil), &nothing)
	return refused
}
