//go:build e2e

package ways

import (
	"google.golang.org/protobuf/proto"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/refusal"
)

// raceMessages is a service of the product that a program asks to use for somebody.
func raceMessages(d *Device) *ProgramAsk {
	d.w.T.Helper()
	p := d.w.Product
	service := p.AddProgramService("Messages")
	return p.NewProgram("Helper", ByItsAddress, service).Asks(d, service)
}

// raceTakesPrograms is a company whose people may use programs.
func raceTakesPrograms(w *World, allowed pb.ProgramsAllowed) *Company {
	w.T.Helper()
	c := raceAcme(w)
	c.Admin().SetRule(func(r *pb.TenantRule) {
		r.Programs = &pb.ProgramRule{Allowed: allowed, ChangesAllowed: true}
	})
	return c
}

// raceOfProgram is a call that Dana makes about programs.
func raceOfProgram(req func(d *Device) proto.Message) func(w *World) raceSend {
	return func(w *World) raceSend {
		d := raceDana(w)
		d.MakePasskey("Laptop")
		return raceFrom(d, req(d))
	}
}

// raceWord is the program that a company or the product says something of: an app that acts for people, as anybody can
// name one.
func raceWord(w *World) string {
	w.T.Helper()
	p := w.Product
	return p.NewProgram("Helper", AsAnApp, p.AddProgramService("Messages")).ID
}

// raceProgramCalls are the calls about programs that act for people.
func raceProgramCalls() map[string]raceCall {
	const why = "It read more than it had to."
	calls := map[string]raceCall{
		"AnswerProgram": {
			differs: []string{"redirect_uri"},
			ready:   raceOfProgram(func(d *Device) proto.Message { return raceMessages(d).said(true) }),
		},
		// A program's request runs out within minutes, so a day later nobody knows it any more.
		"AskTenantForProgram": {again: racePromised, late: refusal.ProgramRequestUnknown, ready: func(w *World) raceSend {
			c := raceTakesPrograms(w, pb.ProgramsAllowed_PROGRAMS_ALLOWED_LISTED)
			bob := raceBob(c)
			// A request belongs to whoever looked at it first.
			ask := raceMessages(bob).Sees()
			return raceFrom(bob, &pb.AskTenantForProgramRequest{RequestId: ask.GetRequestId(), TenantId: c.ID, Note: "It sorts my mail."})
		}},
		"CreateProgramToken": {
			again: racePromised, differs: []string{"token"},
			needs: []Option{Set("ways.programs.tokens_by_hand", true)},
			ready: raceOfProgram(func(d *Device) proto.Message {
				programNames(d)
				service := d.w.Product.AddProgramService("Messages")
				return &pb.CreateProgramTokenRequest{
					Name: "Build machine", Resource: service.Row.GetResource(),
					Scopes: []string{service.Row.GetSettings().GetScopes()[0].GetScope()}, ClientRequestId: randomHex(16),
				}
			}),
			other: func(m proto.Message) { m.(*pb.CreateProgramTokenRequest).Name = "Test machine" },
		},
		"EndMyPrograms": {differs: []string{"ended"}, ready: raceOfProgram(func(d *Device) proto.Message {
			raceMessages(d).Yes()
			return &pb.EndMyProgramsRequest{Which: &pb.EndMyProgramsRequest_All{All: true}}
		})},
		"EndTenantPrograms": {differs: []string{"ended"}, ready: func(w *World) raceSend {
			c := raceTakesPrograms(w, pb.ProgramsAllowed_PROGRAMS_ALLOWED_ANY)
			bob := raceBob(c)
			raceMessages(bob).Yes(InCompany(c))
			return raceIn(c, &pb.EndTenantProgramsRequest{
				TenantId: c.ID, Which: &pb.EndTenantProgramsRequest_UserId{UserId: bob.Person.ID}, Reason: why,
			})
		}},
		"EndProjectPrograms": {differs: []string{"ended"}, ready: func(w *World) raceSend {
			d := raceDana(w)
			raceMessages(d).Yes()
			return raceOnConsole(w, &pb.EndProjectProgramsRequest{
				ProjectId: w.Product.ID, Which: &pb.EndProjectProgramsRequest_UserId{UserId: d.Person.ID}, Reason: why,
			})
		}},
		"SetTenantProgram": {ready: func(w *World) raceSend {
			c := raceTakesPrograms(w, pb.ProgramsAllowed_PROGRAMS_ALLOWED_LISTED)
			return raceIn(c, &pb.SetTenantProgramRequest{
				TenantId: c.ID, ClientId: raceWord(w), Word: pb.ProgramWord_PROGRAM_WORD_ALLOWED,
			})
		}},
		"SetProjectProgram": {ready: func(w *World) raceSend {
			return raceOnConsole(w, &pb.SetProjectProgramRequest{
				ProjectId: w.Product.ID, ClientId: raceWord(w), Word: pb.ProgramWord_PROGRAM_WORD_REFUSED, Reason: why,
			})
		}},
	}
	for name, call := range calls {
		call.needs = append(call.needs, Set("ways.programs.on", true))
		calls[name] = call
	}
	return calls
}

// raceCrew is a group of a company's people.
func raceCrew(c *Company) string {
	c.w.T.Helper()
	made := Do(c.w, c.Admin().SetTenantGroup, &pb.SetTenantGroupRequest{TenantId: c.ID, Name: "Crew", ClientRequestId: randomHex(16)})
	return made.GetGroup().GetGroupId()
}

// raceCrewCalls are the calls about the groups of a company.
func raceCrewCalls() map[string]raceCall {
	return map[string]raceCall{
		"SetTenantGroup": {
			again: racePromised,
			ready: func(w *World) raceSend {
				c := raceAcme(w)
				return raceIn(c, &pb.SetTenantGroupRequest{TenantId: c.ID, Name: "Crew", ClientRequestId: randomHex(16)})
			},
			other: func(m proto.Message) { m.(*pb.SetTenantGroupRequest).Name = "Shore crew" },
		},
		"RemoveTenantGroup": {again: racePromised, ready: func(w *World) raceSend {
			c := raceAcme(w)
			return raceIn(c, &pb.RemoveTenantGroupRequest{TenantId: c.ID, GroupId: raceCrew(c)})
		}},
		"ChangeTenantGroupMembers": {ready: raceOfMember(func(c *Company, bob *Device) proto.Message {
			return &pb.ChangeTenantGroupMembersRequest{TenantId: c.ID, GroupId: raceCrew(c), AddUserIds: []string{bob.Person.ID}}
		})},
	}
}
