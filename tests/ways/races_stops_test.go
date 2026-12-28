//go:build e2e

package ways

import (
	"maps"
	"net/http"
	"slices"
	"strconv"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
)

const (
	// raceBatch is how many people a change is made ready for at a time.
	raceBatch = 20
	// raceMostStops is more places than any change has where it can be cut off.
	raceMostStops = 1000
)

// raceStep is a change that is ready to be asked for, about one person nobody else's change is about.
type raceStep struct {
	sends func() *Refusal
	// who are the people that hear of it.
	who []*Person
	// in is the app they had open, where they had one.
	in *Inside
}

// raceLong is a change of many writes.
type raceLong struct {
	needs []Option
	// scene makes what all of them have in common, and returns what makes it ready for the people from first on, n of
	// them.
	scene func(w *World) func(first, n int) []raceStep
}

// raceSaid is what a change came to: what is another thing in each table, and what became known.
type raceSaid struct {
	changed map[string]string
	told    map[string]int
}

// raceStops asks for a change again and again, each time about somebody else and cut off at another place. The service
// that is cut off has another beside it, which is not.
type raceStops struct {
	w        *World
	cut      *raceCut
	off, on  *Node
	makes    func(first, n int) []raceStep
	made     int
	left     []raceStep
	complete raceSaid
}

func newRaceStops(t *testing.T, change raceLong) *raceStops {
	t.Helper()
	cut := newRaceCut(t)
	w := New(t, append([]Option{Servers(2), Host(cut.between)}, change.needs...)...)
	nodes := w.running()
	s := &raceStops{w: w, cut: cut, off: nodes[0], on: nodes[1]}
	raceOnly(w, s.on)
	s.makes = change.scene(w)
	refused, _, whole := s.asks(s.next(), 0, 0)
	if refused != nil {
		t.Fatalf("the change has to work when nothing is cut, and was refused: %s", raceWords(refused))
	}
	if len(whole.changed) == 0 {
		t.Fatal("the change wrote nothing, so nothing can be cut")
	}
	s.complete = whole
	return s
}

// next is the change for somebody it was not asked for yet.
func (s *raceStops) next() raceStep {
	s.w.T.Helper()
	if len(s.left) == 0 {
		s.left = s.makes(s.made, raceBatch)
		s.made += raceBatch
		s.w.Settle()
		raceForgets(s.w)
	}
	step := s.left[0]
	s.left = s.left[1:]
	return step
}

// asks sends a change to the service that is cut off before that statement or after that commit, where zero is never.
// Then the other one goes on with what is left to do. It says whether the service was cut off at all.
func (s *raceStops) asks(step raceStep, statement, commit int) (refused *Refusal, was bool, said raceSaid) {
	w := s.w
	w.T.Helper()
	raceOnly(w, s.on)
	told := s.told(step)
	raceOnly(w, s.off)
	raceWake(w, w.Person("nobody@example.net").Device("Kiosk"))
	rows := raceRowsOf(w)
	s.cut.arm(statement, commit)
	refused = step.sends()
	was = s.cut.mend()
	raceOnly(w, s.on)
	now := s.told(step) // What is left to do is done first.
	return refused, was, raceSaid{changed: raceRowsOf(w).since(rows), told: raceMore(now, told)}
}

// told is what became known to the people of a change, and to the app they had open.
func (s *raceStops) told(step raceStep) map[string]int {
	s.w.T.Helper()
	told := raceTold(s.w, step.who...)
	if n := raceNotices(step.in); n > 0 {
		told["notice to an app"] = n
	}
	return told
}

// raceNotices is how often an app was told that somebody it had let in is out.
func raceNotices(in *Inside) int {
	if in == nil {
		return 0
	}
	t := in.App.w.T
	t.Helper()
	n := 0
	for _, r := range in.App.Server.Asked(appSignedOut) {
		notice, isOne, err := in.App.site.noticeIn(r.WithContext(t.Context()))
		if err != nil {
			t.Errorf("an app was told of a sign-out and may not believe it: %v", err)
		}
		if isOne && notice.Session == in.Session {
			n++
		}
	}
	return n
}

// at cuts the service off at one place, and says whether that place was reached.
func (s *raceStops) at(where string, statement, commit int) bool {
	w := s.w
	w.T.Helper()
	step := s.next()
	refused, was, first := s.asks(step, statement, commit)
	nothing := len(first.changed) == 0
	switch {
	case refused == nil && nothing:
		w.T.Errorf("cut off %s, the service said yes, and nothing was done", where)
	case refused != nil && !was:
		w.T.Errorf("nothing was cut off, and the change was refused: %s", raceWords(refused))
	case refused != nil && refused.Reason != "":
		w.T.Errorf("cut off %s, the caller was told that something is wrong with what they asked: %s", where, raceWords(refused))
	case commit > 0 && was && nothing && s.cut.written() != "":
		w.T.Errorf("cut off %s, nothing was done, though this had been written for good:\n%s", where, s.cut.written())
	}
	if nothing {
		if len(first.told) > 0 {
			w.T.Errorf("cut off %s, nothing was done, and yet this became known: %v", where, first.told)
		}
	} else {
		s.whole(where, first)
	}

	rows, told := raceRowsOf(w), s.told(step)
	refused = step.sends() // Asked again, and the other server answers.
	again := raceSaid{told: raceMore(s.told(step), told)}
	again.changed = raceRowsOf(w).since(rows)
	switch {
	case nothing && refused != nil:
		w.T.Errorf("cut off %s, nothing was done, and asked again it is refused: %s", where, raceWords(refused))
	case nothing:
		s.whole(where+" and asked again", again)
	case refused != nil && !slices.Contains(raceTells, refused.Code):
		w.T.Errorf("cut off %s, all was done, and asked again it is refused with what does not tell so: %s", where, raceWords(refused))
	case len(again.told) > 0:
		w.T.Errorf("cut off %s, all was done, and asked again this became known once more: %v", where, again.told)
	}
	return was
}

// whole checks that a change came to what it comes to when nothing is cut.
func (s *raceStops) whole(where string, said raceSaid) {
	s.w.T.Helper()
	if !maps.Equal(said.changed, s.complete.changed) {
		s.w.T.Errorf("cut off %s, a part was done: these tables changed\n%v\nand the whole change is\n%v",
			where, said.changed, s.complete.changed)
	}
	if !maps.Equal(said.told, s.complete.told) {
		s.w.T.Errorf("cut off %s, this became known: %v, and what must is %v", where, said.told, s.complete.told)
	}
}

// raceStopsEverywhere cuts a change off before each of its statements, and then after each of its commits before the
// service hears of it.
func raceStopsEverywhere(t *testing.T, change raceLong) {
	t.Helper()
	s := newRaceStops(t, change)
	places := func(at func(n int) bool) int {
		for n := 1; n < raceMostStops; n++ {
			if !at(n) {
				return n - 1
			}
		}
		t.Fatalf("after %d places there was still another one to cut the change off at", raceMostStops)
		return 0
	}
	statements := places(func(n int) bool { return s.at("before statement "+strconv.Itoa(n), n, 0) })
	commits := places(func(n int) bool { return s.at("after commit "+strconv.Itoa(n), 0, n) })
	if statements == 0 || commits == 0 {
		t.Errorf("the change was cut off before %d statements and after %d commits, and must be at both", statements, commits)
	}
	t.Logf("cut off before each of %d statements and after each of %d commits", statements, commits)
}

// raceAtWork makes people members of a company, who are in it and have an app of it open. Without an app they are only
// in it.
func raceAtWork(c *Company, a *App, names []string) ([]*Device, []*Inside) {
	w := c.w
	w.T.Helper()
	devices := raceSignUps(w, names)
	raceJoins(w, c, devices)
	raceEntries(w, c, devices)
	if a == nil {
		return devices, make([]*Inside, len(devices))
	}
	return devices, raceOpens(w, a, devices)
}

// raceStaff names the people from first on of those a change is about.
func raceStaff(first, n int, domain string) []string {
	return raceNames("crew"+strconv.Itoa(first), domain, n)
}

// raceSteps makes a change ready about each device.
func raceSteps(devices []*Device, inside []*Inside, sends func(i int) *Refusal) []raceStep {
	steps := make([]raceStep, len(devices))
	for i, d := range devices {
		steps[i] = raceStep{who: []*Person{d.Person}, sends: func() *Refusal { return sends(i) }}
		if inside != nil {
			steps[i].in = inside[i]
		}
	}
	return steps
}

// raceOneCall sends a request and keeps only whether it was refused.
func raceOneCall[Req, Res any](w *World, call Call[Req, Res], req *Req) *Refusal {
	_, refused := Try(w, call, req)
	return refused
}

// raceLongest are the changes that write the most, by what they do.
func raceLongest() map[string]raceLong {
	return map[string]raceLong{
		"a member is removed": {scene: func(w *World) func(first, n int) []raceStep {
			c, wiki := raceWithWiki(w)
			return func(first, n int) []raceStep {
				devices, inside := raceAtWork(c, wiki, raceStaff(first, n, "acme.example"))
				admin := c.Admin()
				return raceSteps(devices, inside, func(i int) *Refusal {
					return raceOneCall(w, admin.RemoveTenantMember, leavingOf(c, devices[i].Person))
				})
			}
		}},
		"an address is taken back": {scene: func(w *World) func(first, n int) []raceStep {
			c, wiki := raceWithWiki(w)
			return func(first, n int) []raceStep {
				names := raceStaff(first, n, "acme.example")
				devices, inside := raceAtWork(c, wiki, names)
				admin := c.Admin()
				return raceSteps(devices, inside, func(i int) *Refusal {
					return raceOneCall(w, admin.TakeBackAddress, &pb.TakeBackAddressRequest{
						TenantId: c.ID, Address: names[i], ClientRequestId: "back-" + names[i],
					})
				})
			}
		}},
		"an account is closed": {scene: func(w *World) func(first, n int) []raceStep {
			c, wiki := raceWithWiki(w)
			return func(first, n int) []raceStep {
				devices, inside := raceAtWork(c, wiki, raceStaff(first, n, "example.net"))
				return raceSteps(devices, inside, func(i int) *Refusal {
					return raceOneCall(w, devices[i].DeleteMyAccount, &pb.DeleteMyAccountRequest{})
				})
			}
		}},
		"an app is opened": {scene: func(w *World) func(first, n int) []raceStep {
			c, wiki := raceWithWiki(w)
			return func(first, n int) []raceStep {
				devices, _ := raceAtWork(c, nil, raceStaff(first, n, "example.net"))
				asks := raceAsksToOpen(w, wiki, devices)
				return raceSteps(devices, nil, func(i int) *Refusal {
					return raceOneCall(w, devices[i].DecideOIDCAuthorization, asks[i].decision(0, true))
				})
			}
		}},
		"two accounts are merged": {
			needs: []Option{Set("ways.merge_accounts", true)},
			scene: func(w *World) func(first, n int) []raceStep {
				c, wiki := raceWithWiki(w)
				return func(first, n int) []raceStep {
					names := raceStaff(first, n, "example.com")
					others, inside := raceAtWork(c, wiki, names)
					devices := raceSignUps(w, raceStaff(first, n, "example.net"))
					w.Pass(time.Minute)
					proofs := raceShown(w, devices, names)
					steps := raceSteps(devices, inside, func(i int) *Refusal {
						return raceOneCall(w, devices[i].MergeAccounts, &pb.MergeAccountsRequest{ProofId: proofs[i]})
					})
					for i := range steps {
						steps[i].who = append(steps[i].who, others[i].Person)
					}
					return steps
				}
			},
		},
		"an account is let go": {scene: func(w *World) func(first, n int) []raceStep {
			c := raceAcme(w)
			return func(first, n int) []raceStep {
				work, own := raceStaff(first, n, "acme.example"), raceStaff(first, n, "example.net")
				devices, addresses := make([]*Device, n), make([]*pb.Identifier, n)
				for i := range devices {
					devices[i], addresses[i] = doorsAsking(c, work[i], own[i])
				}
				admin := c.Admin()
				return raceSteps(devices, nil, func(i int) *Refusal {
					return raceOneCall(w, admin.ReleaseAccount, &pb.ReleaseAccountRequest{
						TenantId: c.ID, UserId: devices[i].Person.ID, IdentifierId: addresses[i].GetId(),
					})
				})
			}
		}},
		"a directory brings somebody in": {scene: func(w *World) func(first, n int) []raceStep {
			directory := raceAcme(w).Admin().ConnectDirectory(Entra)
			return func(first, n int) []raceStep {
				steps := make([]raceStep, n)
				for i, address := range raceStaff(first, n, "acme.example") {
					body := w.asJSON(directory.whole(raceListed(address), ""))
					steps[i] = raceStep{who: []*Person{w.Person(address)}, sends: func() *Refusal {
						return raceDirectorySays(directory.Calls(http.MethodPost, scimUsers, body))
					}}
				}
				return steps
			}
		}},
		"a directory lets somebody go": {
			needs: []Option{Set("ways.directory_hold_above", raceMostStops)},
			scene: func(w *World) func(first, n int) []raceStep {
				c, wiki := raceWithWiki(w)
				directory := c.Admin().ConnectDirectory(Entra)
				return func(first, n int) []raceStep {
					names := raceStaff(first, n, "acme.example")
					devices, inside := raceAtWork(c, wiki, names)
					paths := make([]string, n)
					for i, address := range names {
						directory.Sends(raceListed(address))
						paths[i] = scimUsers + "/" + directory.idOf(address)
					}
					return raceSteps(devices, inside, func(i int) *Refusal {
						return raceDirectorySays(directory.Calls(http.MethodDelete, paths[i], ""))
					})
				}
			},
		},
	}
}

// raceWithWiki is a company with an app for everybody in it.
func raceWithWiki(w *World) (*Company, *App) {
	w.T.Helper()
	c := raceAcme(w)
	return c, c.Admin().AddApp("Wiki", pb.AppKind_APP_KIND_OIDC, ToEveryone("Reader"))
}

// raceListed is somebody as a directory has them.
func raceListed(address string) Listed {
	return Listed{ExternalID: "x-" + address, Address: address, Name: "Sam Reed", Active: true}
}

// raceDirectorySays is the answer to a directory in the words of a call.
func raceDirectorySays(a Answered) *Refusal {
	switch {
	case a.Status == 0 || a.Status >= http.StatusInternalServerError:
		return &Refusal{Code: connect.CodeUnavailable, Says: a.Says}
	case a.Status == http.StatusConflict:
		return &Refusal{Code: connect.CodeAlreadyExists, Says: a.Says}
	case a.Status == http.StatusNotFound:
		return &Refusal{Code: connect.CodeNotFound, Says: a.Says}
	case a.Status >= http.StatusBadRequest:
		return &Refusal{Code: connect.CodeInvalidArgument, Says: a.Says}
	default:
		return nil
	}
}

// raceSweepStops cuts a service off in the middle of the work it does by itself, before each statement of it. Places
// that end by time are what it had to end. The other server goes on with whatever the first had begun, once that may no
// longer be at it. The work is long, so several worlds share its statements: this one takes every worldsth of them.
func raceSweepStops(t *testing.T, world, worlds int) {
	t.Helper()
	const (
		guests = 3
		soon   = 10 * time.Minute
		// takenOver is longer than anything is kept for the server that began it.
		takenOver = 5 * time.Minute
	)
	cut := newRaceCut(t)
	w := New(t, Servers(2), Host(cut.between))
	nodes := w.running()
	off, on := nodes[0], nodes[1]
	raceOnly(w, on)
	c, wiki := raceWithWiki(w)
	var must []map[string]int
	cuts, stops := 0, 0 // At first nothing is cut.
	for next := world; stops < raceMostStops; stops, next = next, next+worlds {
		devices, inside := raceAtWork(c, wiki, raceStaff(stops, guests, "example.net"))
		admin := c.Admin()
		ends := timestamppb.New(w.Clock.Now().Add(soon))
		before := make([]map[string]int, guests)
		for i, d := range devices {
			Do(w, admin.SetMembershipEnd, &pb.SetMembershipEndRequest{TenantId: c.ID, UserId: d.Person.ID, EndsAt: ends})
			before[i] = raceTold(w, d.Person)
		}
		raceOnly(w, off)
		raceWake(w, w.Person("nobody@example.net").Device("Kiosk"))
		w.Clock.Pass(soon)
		cut.arm(stops, 0)
		failed := raceWorks(t, off)
		was := cut.mend()
		if failed != nil && !was {
			t.Fatalf("nothing was cut off, and the work that is due failed: %v", failed)
		}
		raceOnly(w, on)
		w.Pass(takenOver)

		told := make([]map[string]int, guests)
		admin = c.Admin()
		for i, d := range devices {
			told[i] = raceMore(raceTold(w, d.Person), before[i])
			if n := raceNotices(inside[i]); n > 0 {
				told[i]["notice to an app"] = n
			}
			if stops > 0 {
				raceOnItsWay(w, d.Person, told[i])
			}
			if why := admin.Place(d.Person).GetPausedReason(); why != identity.PausedEnded {
				t.Errorf("cut off before statement %d, a place that is over is paused for %q", stops, why)
			}
		}
		if stops == 0 { // Nothing was cut yet, so this is what must become known.
			must = told
			if len(must[0]) == 0 {
				t.Fatal("nobody hears of a place that ended")
			}
			continue
		}
		for i := range told {
			if !maps.Equal(told[i], must[i]) {
				t.Errorf("cut off before statement %d, this became known of a place that ended: %v, and what must is %v",
					stops, told[i], must[i])
			}
		}
		if !was {
			break
		}
		cuts++
		raceForgets(w)
	}
	if cuts == 0 || stops >= raceMostStops {
		t.Errorf("the work was cut off at %d places", cuts)
	}
	t.Logf("cut off before %d statements of the work that was due, of fewer than %d", cuts, stops)
}

// raceOnItsWay takes out of what somebody was told what came a second time because a service was cut off with it on its
// way: nobody knows then whether it arrived, so it is sent once more and never lost. A letter comes again under its own
// id, so whoever gets it can tell, and an app is told once more of a session that is over already.
func raceOnItsWay(w *World, who *Person, told map[string]int) {
	w.T.Helper()
	came := map[string]int{}
	for _, name := range who.Names {
		for _, letter := range w.Post.To(name) {
			if came[letter.ID]++; letter.ID != "" && came[letter.ID] == 2 {
				told["letter "+letter.Kind]--
			}
		}
	}
	if told["notice to an app"] == 2 {
		told["notice to an app"] = 1
	}
}

// raceWorks has one service do what is due, until nothing is or it fails.
func raceWorks(t *testing.T, n *Node) error {
	t.Helper()
	for range maxRounds {
		done, err := n.server.Work(t.Context())
		if err != nil {
			return err
		}
		if done == 0 {
			return nil
		}
	}
	t.Fatalf("there is still work to do after %d rounds", maxRounds)
	return nil
}
