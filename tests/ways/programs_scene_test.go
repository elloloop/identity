//go:build e2e

package ways

import (
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
)

// programStory is a product that takes programs, with a messages service and Alice.
type programStory struct {
	w        *World
	messages *ProgramService
	alice    *Device
}

func newProgramStory(t *testing.T, options ...Option) *programStory {
	w := New(t, append([]Option{Set("ways.programs.on", true)}, options...)...)
	return &programStory{w: w, messages: w.Product.AddProgramService("Messages"), alice: w.Person("alice@example.com").SignUp()}
}

// programKnocks calls a service with no token at all.
func programKnocks(g *Program, d *Device, s *ProgramService) programAnswer {
	g.w.T.Helper()
	r, err := http.NewRequestWithContext(g.w.T.Context(), http.MethodGet, s.Server.URL+"/"+s.scopes()[0], http.NoBody)
	if err != nil {
		g.w.T.Fatalf("asking a service: %v", err)
	}
	answer, err := g.sends(r, d)
	if err != nil {
		g.w.T.Fatalf("%s cannot reach the service: %v", g.Name, err)
	}
	return answer
}

// programList is what somebody sees on their own list of programs.
func programList(d *Device) []*pb.ProgramGrant {
	d.w.T.Helper()
	return Do(d.w, d.ListMyPrograms, &pb.ListMyProgramsRequest{}).GetGrants()
}

// programEnds has somebody end one program on their list.
func programEnds(d *Device, grantID string) {
	d.w.T.Helper()
	Do(d.w, d.EndMyPrograms, &pb.EndMyProgramsRequest{Which: &pb.EndMyProgramsRequest_GrantId{GrantId: grantID}})
}

// programDead waits as long as a service may believe an answer, and checks that the program is served and renewed no more.
func programDead(c *Connected, what string) {
	w := c.Program.w
	w.T.Helper()
	w.Pass(programAttackKeeps + programAttackMinute/60)
	Equal(w.T, what+": what the service says", c.Calls(programAttackReads), http.StatusUnauthorized)
	Equal(w.T, what+": what a renewal says", c.Renews(), "invalid_grant")
}

// programRace is a product on two servers that takes programs, with many people's room to ask.
func programRace(t *testing.T, options ...Option) *programStory {
	return newProgramStory(t, append([]Option{Servers(2), raceRoom()}, options...)...)
}

// programsAsked counts the programs that programAsked made.
var programsAsked atomic.Int64

// programAsked is one person with a program that asks, and has had no answer.
func programAsked(s *programStory, name string) *ProgramAsk {
	s.w.T.Helper()
	d := s.w.Person(name).SignUp()
	// A program's name may not read as an email address, so it has a number and not its person's name.
	called := "Helper " + strconv.FormatInt(programsAsked.Add(1), 10)
	k := s.w.Product.NewProgram(called, ByItsAddress).Asks(d, s.messages, programAttackReads)
	programNames(d)
	return k
}
