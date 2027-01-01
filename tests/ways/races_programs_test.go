//go:build e2e

package ways

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// One request is answered twice at the same moment on two servers, and one answer is written.
func TestTwoAnswersToOneRequest(t *testing.T) {
	t.Parallel()
	const times = 100
	twice := func(s *programStory, k *ProgramAsk, one, other *pb.AnswerProgramRequest, devices ...*Device) int {
		w := s.w
		w.T.Helper()
		if len(devices) == 0 {
			devices = []*Device{k.Device}
		}
		says := []*pb.AnswerProgramRequest{one, other}
		answers := AtOnce(w, 2, func(i int) raceAnswer[pb.AnswerProgramResponse] {
			return raceTry(w, devices[i%len(devices)].AnswerProgram, says[i])
		})
		written := 0
		for _, a := range answers {
			if a.refused == nil {
				written++
				continue
			}
			Equal(w.T, "what the other is told", a.refused.Reason, refusal.ProgramRequestAnswered)
		}
		assert.Positive(w.T, written, "one is written")
		if written == 2 {
			first, second := answers[0].res.GetRedirectUri(), answers[1].res.GetRedirectUri()
			Equal(w.T, "both read the same answer", programRaceNoCode(w, first), programRaceNoCode(w, second))
			assert.NotEqual(w.T, first, second, "each has a code of its own")
		}
		return written
	}
	oneEach := func(s *programStory, d *Device, grants int) {
		s.w.T.Helper()
		s.w.Settle()
		assert.Len(s.w.T, programList(d), grants, "grants")
		assert.LessOrEqual(s.w.T, programAttackMails(d, "program_connected"), grants, "mails")
	}
	t.Run("yes twice with the same words", func(t *testing.T) {
		t.Parallel()
		s := programRace(t)
		k := programAsked(s, "one@example.com")
		says := k.said(true)
		for range times {
			twice(s, k, says, says)
		}
		oneEach(s, k.Device, 0)
		assert.Len(t, s.w.Events.Heard("program.connected"), 0, "nothing traded yet")
		k.goesOn(Do(s.w, k.Device.AnswerProgram, says).GetRedirectUri())
		oneEach(s, k.Device, 1)
		assert.Len(t, s.w.Events.Heard("program.connected"), 1)
	})
	t.Run("yes and no", func(t *testing.T) {
		t.Parallel()
		s := programRace(t)
		for i := range times {
			k := programAsked(s, "person"+strconv.Itoa(i)+"@example.com")
			Equal(t, "how many of two answers are written", twice(s, k, k.said(true), k.said(false)), 1)
		}
		raceNothingBroke(s.w)
	})
	t.Run("two companies", func(t *testing.T) {
		t.Parallel()
		s := programRace(t)
		acme := raceAcme(s.w)
		beta := s.w.Company("Beta", s.w.Person("carol@beta.example"), "beta.example")
		bob := raceBob(acme)
		attackPlace(beta, bob, identity.RoleMember)
		acme.Admin().SetRule(programAttackTakes())
		beta.Admin().SetRule(programAttackTakes())
		bob.Recently()
		k := s.w.Product.NewProgram("Desk Helper", ByItsAddress).Asks(bob, s.messages, programAttackReads)
		Equal(t, "how many of two companies are written", twice(s, k, k.said(true, InCompany(acme)), k.said(true, InCompany(beta))), 1)
	})
	t.Run("two devices", func(t *testing.T) {
		t.Parallel()
		s := programRace(t)
		k := programAsked(s, "one@example.com")
		s.w.Pass(codeEvery)
		phone := k.Device.Person.Device("Phone")
		phone.SignIn(k.Device.Person.Code("one@example.com"))
		says := k.said(true)
		twice(s, k, says, says, k.Device, phone)
	})
	t.Run("an answer and the admins asked at once", func(t *testing.T) {
		t.Parallel()
		s := programRace(t)
		acme := raceAcme(s.w)
		bob := raceBob(acme)
		acme.Admin().SetRule(programAttackTakes(func(r *pb.ProgramRule) { r.Allowed = pb.ProgramsAllowed_PROGRAMS_ALLOWED_LISTED }))
		for range 20 {
			k := s.w.Product.NewProgram("Desk Helper", ByItsAddress).Asks(bob, s.messages, programAttackReads)
			says := k.said(true)
			AtOnce(s.w, 2, func(i int) *Refusal {
				if i == 0 {
					_, refused := Try(s.w, bob.AnswerProgram, says)
					return refused
				}
				_, refused := Try(s.w, bob.AskTenantForProgram, &pb.AskTenantForProgramRequest{RequestId: k.RequestID, TenantId: acme.ID})
				return refused
			})
		}
		raceNothingBroke(s.w)
	})
}

// programRaceNoCode is where an answer sends the browser, without the code in it.
func programRaceNoCode(w *World, to string) string {
	w.T.Helper()
	at, err := url.Parse(to)
	require.NoError(w.T, err)
	query := at.Query()
	assert.NotEmpty(w.T, query.Get("code"), "a yes brings a code")
	query.Del("code")
	at.RawQuery = query.Encode()
	return at.String()
}

// One code is traded on two servers at once, and no grant lives on after two trades.
func TestACodeIsTradedTwiceAtOnce(t *testing.T) {
	t.Parallel()
	two := func(s *programStory, k *ProgramAsk, forms [2]url.Values) []programAttackSaid {
		return AtOnce(s.w, 2, func(i int) programAttackSaid {
			return programAttackPosts(s.w.Product, s.w.newNetwork(), programAttackTokensAt, forms[i])
		})
	}
	taken := func(said []programAttackSaid) (n int) {
		for _, one := range said {
			if one.status == http.StatusOK {
				n++
			}
		}
		return n
	}
	t.Run("a hundred codes", func(t *testing.T) {
		t.Parallel()
		s := programRace(t, Set("ways.programs.most_grants", 1000))
		k := programAsked(s, "one@example.com")
		for i := range 100 {
			if i%20 == 19 {
				s.w.Pass(programAttackMinute) // One network may ask only so often in a minute.
			}
			next := k.Program.Asks(k.Device, s.messages, programAttackReads)
			form := programAttackTrade(next, programAttackCode(next))
			said := two(s, next, [2]url.Values{form, form})
			assert.LessOrEqual(t, taken(said), 1, "never two")
		}
		assert.Empty(t, programList(k.Device), "no grant lives after two trades")
		raceNothingBroke(s.w)
	})
	t.Run("two polls", func(t *testing.T) {
		t.Parallel()
		s := programRace(t, Set("ways.programs.codes", true))
		d := s.w.Person("one@example.com").SignUp()
		k := s.w.Product.NewProgram("Screen Helper", ByItsAddress).ShowsCodes().AsksWithACode(d, s.messages, programAttackReads)
		Do(s.w, d.AnswerProgram, k.said(true))
		s.w.Clock.Pass(k.every)
		form := programAttackPoll(k.Program, k.poll)
		Equal(t, "how many polls have the tokens", taken(two(s, k, [2]url.Values{form, form})), 1)
	})
	t.Run("a trade and a wrong trade", func(t *testing.T) {
		t.Parallel()
		s := programRace(t)
		k := programAsked(s, "one@example.com")
		right := programAttackTrade(k, programAttackCode(k))
		wrong := maps.Clone(right)
		wrong.Set("code_verifier", strings.Repeat("a", 64))
		assert.LessOrEqual(t, taken(two(s, k, [2]url.Values{right, wrong})), 1)
		raceNothingBroke(s.w)
	})
	t.Run("a trade and the end of its minute", func(t *testing.T) {
		t.Parallel()
		s := programRace(t)
		k := programAsked(s, "one@example.com")
		form := programAttackTrade(k, programAttackCode(k))
		s.w.Clock.Pass(time.Minute)
		assert.LessOrEqual(t, taken(two(s, k, [2]url.Values{form, form})), 1)
		raceNothingBroke(s.w)
	})
}

// Two processes that share a file renew one program at once, and both go on.
func TestTwoProcessesRenewAtOnce(t *testing.T) {
	t.Parallel()
	tell := func(t *testing.T, options ...Option) (*programStory, *Connected) {
		s := programRace(t, options...)
		return s, programAsked(s, "one@example.com").Yes()
	}
	atOnce := func(s *programStory, c *Connected, n int) ([]*Connected, []string) {
		copies := make([]*Connected, n)
		for i := range copies {
			copies[i] = c.Copy()
		}
		return copies, AtOnce(s.w, n, func(i int) string { return copies[i].Renews() })
	}
	for name, n := range map[string]int{"two": 2, "ten": 10} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, c := tell(t)
			copies, words := atOnce(s, c, n)
			Equal(t, "what each is told", words, make([]string, n))
			s.w.Pass(Day)
			for _, one := range copies {
				assert.Empty(t, one.Renews(), "it goes on a day later")
			}
		})
	}
	t.Run("one a minute late ends it for all", func(t *testing.T) {
		t.Parallel()
		s, c := tell(t)
		late := c.Copy()
		require.Empty(t, c.Renews())
		require.Empty(t, c.Renews())
		s.w.Pass(2 * time.Minute)
		assert.NotEmpty(t, late.Renews())
		assert.NotEmpty(t, c.Renews())
	})
	t.Run("the bound at zero", func(t *testing.T) {
		t.Parallel()
		s, c := tell(t, Set("ways.times.replay_seconds", 0))
		_, words := atOnce(s, c, 2)
		assert.Contains(t, words, "invalid_grant", "no token is taken twice")
	})
	for name, later := range map[string]time.Duration{"at once": 0, "a day later": Day} {
		t.Run("asked again after the answer was lost, "+name, func(t *testing.T) {
			t.Parallel()
			s, c := tell(t)
			lost := c.Copy()
			require.Empty(t, lost.Renews())
			s.w.Pass(later)
			require.Empty(t, c.Renews())
			assert.Equal(t, http.StatusOK, c.Calls(programAttackReads))
			assert.Empty(t, c.Renews(), "it goes on")
		})
	}
}

// A hundred people's programs renew, trade and are let in while something ends them, and afterwards nothing lives.
func TestAProgramIsEndedWhileItRenews(t *testing.T) {
	t.Parallel()
	const people = 100
	type story struct {
		*programStory
		acme  *Company
		admin *Visit
		bob   *Device
		staff *Device
		g     *Program
	}
	tell := func(t *testing.T, servers int) *story {
		s := newProgramStory(t, Servers(servers), raceRoom(), Set("ways.programs.most_grants", 1000),
			Set("ways.programs.tokens_by_hand", true))
		acme := raceAcme(s.w)
		bob := raceBob(acme)
		bob.MakePasskey("Laptop")
		admin := acme.Admin()
		admin.SetRule(programAttackTakes())
		return &story{
			programStory: s, acme: acme, admin: admin, bob: bob, staff: programAttackStaff(s.w.Product),
			g: s.w.Product.NewProgram("Desk Helper", ByItsAddress),
		}
	}
	// How a token made by hand fares. It is no token of the program, so a word about the program leaves it alone.
	type fares struct {
		byHandDies     bool // The end ends a token made by hand too.
		again          bool // The token may be made after the end, which is done once more and then ends it.
		serviceRemoved bool // The service that asks is no more.
	}
	beside := func(s *story, end func(), how fares) {
		w := s.w
		w.T.Helper()
		asks := func() *ProgramAsk { return s.g.Asks(s.bob, s.messages, programAttackReads) }
		renews := asks().Yes(InCompany(s.acme))
		trading := asks()
		trade := programAttackTrade(trading, programAttackCode(trading, InCompany(s.acme)))
		last := asks()
		says := last.said(true, InCompany(s.acme))
		s.bob.Recently()
		made := programAttackTokenByHand(s.messages, "Script")
		made.TenantId = s.acme.ID
		s.admin.Device.Recently()
		s.staff.Recently()
		var traded programAttackSaid
		var token, yes string
		var renewal []url.Values
		for range people {
			renewal = append(renewal, programAttackRenewal(s.g, s.messages, renews.Refresh))
		}
		AtOnce(w, 5, func(i int) bool {
			switch i {
			case 0:
				end()
			case 1:
				for _, form := range renewal[:10] {
					programAttackPosts(w.Product, w.newNetwork(), programAttackTokensAt, form)
				}
			case 2:
				traded = programAttackPosts(w.Product, w.newNetwork(), programAttackTokensAt, trade)
			case 3:
				answer, _ := Try(w, s.bob.AnswerProgram, says)
				yes = answer.GetRedirectUri()
			default:
				answer, _ := Try(w, s.bob.CreateProgramToken, made)
				token = answer.GetToken()
			}
			return true
		})
		w.Pass(11 * time.Second)
		assert.NotEmpty(w.T, renews.Renews(), "a renewal afterwards")
		var tokens struct {
			Access string `json:"access_token"`
		}
		nothing := func(what, access string) {
			w.T.Helper()
			said := programAttackAsks(s.messages, access)
			if how.serviceRemoved {
				said.isRefused(w, what+", asked by a service that is removed", http.StatusUnauthorized, "invalid_client")
				return
			}
			programAttackIsNothing(w, what, said)
		}
		if traded.status == http.StatusOK {
			require.NoError(w.T, json.Unmarshal([]byte(traded.body), &tokens))
			nothing("the traded token", tokens.Access)
		}
		if token != "" && how.byHandDies {
			nothing("the token made by hand", token)
		}
		if yes != "" && !how.again { // It was said before the end, so its code trades for nothing that works.
			code, _, err := last.arrives(yes)
			require.NoError(w.T, err)
			late := programAttackPosts(w.Product, w.newNetwork(), programAttackTokensAt, programAttackTrade(last, code))
			if late.status == http.StatusOK {
				require.NoError(w.T, json.Unmarshal([]byte(late.body), &tokens))
				nothing("a token for the last yes", tokens.Access)
			}
		}
		if token != "" && how.again {
			end()
			w.Pass(11 * time.Second)
			nothing("the token made by hand, after ending everything again", token)
		}
		raceNothingBroke(w)
	}
	ends := map[string]struct {
		does func(*story)
		how  fares
	}{
		"the person ends": {how: fares{again: true}, does: func(s *story) {
			Do(s.w, s.bob.EndMyPrograms, &pb.EndMyProgramsRequest{Which: &pb.EndMyProgramsRequest_All{All: true}})
		}},
		"the place ended": {how: fares{byHandDies: true}, does: func(s *story) {
			Do(s.w, s.admin.RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: s.acme.ID, UserId: s.bob.Person.ID})
		}},
		"Acme refuses": {how: fares{}, does: func(s *story) {
			Do(s.w, s.admin.SetTenantProgram, &pb.SetTenantProgramRequest{
				TenantId: s.acme.ID, ClientId: s.g.ID, Word: pb.ProgramWord_PROGRAM_WORD_REFUSED,
			})
		}},
		"the staff refuse": {how: fares{}, does: func(s *story) {
			Do(s.w, s.staff.SetProjectProgram, &pb.SetProjectProgramRequest{
				ProjectId: s.w.Product.ID, ClientId: s.g.ID, Word: pb.ProgramWord_PROGRAM_WORD_REFUSED, Reason: "It copies mail",
			})
		}},
		"Acme suspended": {how: fares{byHandDies: true}, does: func(s *story) {
			Do(s.w, s.w.Staffed().AdminSuspendTenant, &pb.AdminSuspendTenantRequest{
				ProjectId: s.w.Product.ID, TenantId: s.acme.ID, Reason: "Under review",
			})
		}},
		"the service removed": {how: fares{byHandDies: true, serviceRemoved: true}, does: func(s *story) {
			Do(s.w, s.staff.DeleteProjectResourceServer, &pb.DeleteProjectResourceServerRequest{
				ProjectId: s.w.Product.ID, ResourceServerId: s.messages.Row.GetResourceServerId(),
			})
		}},
		"signed out everywhere": {how: fares{byHandDies: true}, does: func(s *story) {
			Do(s.w, s.bob.SignOutEverywhere, &pb.SignOutEverywhereRequest{})
		}},
		"the group left": {how: fares{byHandDies: true}, does: func(s *story) {
			group := programAttackGroup(s.admin, "Others")
			s.admin.SetRule(programAttackTakes(func(r *pb.ProgramRule) { r.GroupIds = []string{group} }))
		}},
		"the rule no longer lets in": {how: fares{byHandDies: true}, does: func(s *story) {
			s.admin.SetRule(programAttackTakes(func(r *pb.ProgramRule) { r.Allowed = pb.ProgramsAllowed_PROGRAMS_ALLOWED_NOBODY }))
		}},
	}
	for name, end := range ends {
		for servers, on := range map[int]string{1: "one server", 2: "two servers"} {
			t.Run(name+", "+on, func(t *testing.T) {
				t.Parallel()
				s := tell(t, servers)
				beside(s, func() { end.does(s) }, end.how)
			})
		}
	}
}

// The connection is lost before or after what a call writes, and asking again answers or says what to do.
func TestAnAnswerAboutAProgramIsLost(t *testing.T) {
	t.Parallel()
	tell := func(t *testing.T) (*programStory, *raceCut) {
		cut := newRaceCut(t)
		s := newProgramStory(t, Host(cut.between), raceRoom(), Set("ways.programs.tokens_by_hand", true))
		s.alice.MakePasskey("Alice's phone")
		programNames(s.alice)
		return s, cut
	}
	lose := func(s *programStory, cut *raceCut, statement, commit int, does func()) {
		s.w.T.Helper()
		cut.arm(statement, commit)
		does()
		assert.True(s.w.T, cut.mend(), "the connection was cut")
		raceWake(s.w, s.w.Person("nobody@example.net").Device("Kiosk"))
	}
	for point, at := range map[string][2]int{"before the commit": {1, 0}, "after the commit": {0, 1}} {
		statement, commit := at[0], at[1]
		t.Run("a yes, "+point, func(t *testing.T) {
			t.Parallel()
			s, cut := tell(t)
			k := s.w.Product.NewProgram("Desk Helper", ByItsAddress).Asks(s.alice, s.messages, programAttackReads)
			says := k.said(true)
			lose(s, cut, statement, commit, func() { Try(s.w, s.alice.AnswerProgram, says) })
			k.goesOn(Do(s.w, s.alice.AnswerProgram, says).GetRedirectUri())
			assert.Len(t, programList(s.alice), 1)
			s.w.Settle()
			Equal(t, "mails sent once", programAttackMails(s.alice, "program_connected"), 1)
			assert.Len(t, s.w.Events.Heard("program.connected"), 1)
		})
		t.Run("a trade, "+point, func(t *testing.T) {
			t.Parallel()
			s, cut := tell(t)
			k := s.w.Product.NewProgram("Desk Helper", ByItsAddress).Asks(s.alice, s.messages, programAttackReads)
			form := programAttackTrade(k, programAttackCode(k))
			posts := func() programAttackSaid {
				return programAttackPosts(s.w.Product, s.w.newNetwork(), programAttackTokensAt, form)
			}
			lose(s, cut, statement, commit, func() { posts() })
			if posts().status != http.StatusOK {
				assert.Empty(t, programList(s.alice), "a lost trade is over when asked again")
			}
		})
		t.Run("a renewal, "+point, func(t *testing.T) {
			t.Parallel()
			s, cut := tell(t)
			c := s.w.Product.NewProgram("Desk Helper", ByItsAddress).Asks(s.alice, s.messages, programAttackReads).Yes()
			form := programAttackRenewal(c.Program, s.messages, c.Refresh)
			posts := func() programAttackSaid {
				return programAttackPosts(s.w.Product, s.w.newNetwork(), programAttackTokensAt, form)
			}
			lose(s, cut, statement, commit, func() { posts() })
			Equal(t, "asked again", posts().status, http.StatusOK)
		})
		t.Run("a token by hand, "+point, func(t *testing.T) {
			t.Parallel()
			s, cut := tell(t)
			s.alice.Recently()
			req := programAttackTokenByHand(s.messages, "Script")
			lose(s, cut, statement, commit, func() { Try(s.w, s.alice.CreateProgramToken, req) })
			again := Do(s.w, s.alice.CreateProgramToken, req)
			assert.Len(t, programList(s.alice), 1)
			assert.Equal(t, commit == 0, again.GetToken() != "", "a grant that was written has no token to show again")
		})
		t.Run("the word of a company, "+point, func(t *testing.T) {
			t.Parallel()
			s, cut := tell(t)
			acme := raceAcme(s.w)
			admin := acme.Admin()
			req := &pb.SetTenantProgramRequest{
				TenantId: acme.ID, ClientId: s.w.Product.NewProgram("Helper", AsAnApp, s.messages).ID,
				Word: pb.ProgramWord_PROGRAM_WORD_REFUSED,
			}
			admin.Device.Recently()
			lose(s, cut, statement, commit, func() { Try(s.w, admin.SetTenantProgram, req) })
			_, refused := Try(s.w, admin.SetTenantProgram, req)
			if refused != nil {
				Equal(t, "what says to read again", refused.Reason, refusal.ProgramWordStale)
			}
		})
		t.Run("the word of the staff, "+point, func(t *testing.T) {
			t.Parallel()
			s, cut := tell(t)
			staff := programAttackStaff(s.w.Product)
			req := &pb.SetProjectProgramRequest{
				ProjectId: s.w.Product.ID, ClientId: s.w.Product.NewProgram("Helper", AsAnApp, s.messages).ID,
				Word: pb.ProgramWord_PROGRAM_WORD_REFUSED, Reason: "It copies mail",
			}
			lose(s, cut, statement, commit, func() { Try(s.w, staff.SetProjectProgram, req) })
			_, refused := Try(s.w, staff.SetProjectProgram, req)
			if refused != nil {
				Equal(t, "what says to read again", refused.Reason, refusal.ProgramWordStale)
			}
		})
		t.Run("a new secret of a service, "+point, func(t *testing.T) {
			t.Parallel()
			s, cut := tell(t)
			owner := programAttackStaff(s.w.Product)
			req := &pb.RotateProjectResourceServerSecretRequest{
				ProjectId: s.w.Product.ID, ResourceServerId: s.messages.Row.GetResourceServerId(),
			}
			lose(s, cut, statement, commit, func() { Try(s.w, owner.RotateProjectResourceServerSecret, req) })
			again := Do(s.w, owner.RotateProjectResourceServerSecret, req)
			s.messages.keeps(again.GetResourceServer(), again.GetSecret())
			programAttackIsNothing(s.w, "no token", programAttackAsks(s.messages, "none"))
		})
	}
}

// A product takes two programs for a person who has one, and of two more at once one is let in.
func TestTheLastProgramThatFits(t *testing.T) {
	t.Parallel()
	tell := func(t *testing.T) (*programStory, func() *ProgramAsk, *Connected) {
		s := programRace(t, Set("ways.programs.most_grants", 2), Set("ways.programs.tokens_by_hand", true))
		s.alice.MakePasskey("Alice's phone")
		asks := func() *ProgramAsk {
			return s.w.Product.NewProgram("Desk Helper", ByItsAddress).Asks(s.alice, s.messages, programAttackReads)
		}
		return s, asks, asks().Yes()
	}
	// A yes makes no grant: the trade of its code does, and there the last place is taken.
	trades := func(s *programStory, k *ProgramAsk, address string) bool {
		s.w.T.Helper()
		code, told, err := k.arrives(address)
		require.NoError(s.w.T, err)
		require.Empty(s.w.T, told, "a yes")
		_, not := k.trades(s.w.T.Context(), code)
		if not == nil {
			return true
		}
		Equal(s.w.T, "what the program that does not fit is told", not.Word, "invalid_grant")
		return false
	}
	t.Run("two yeses", func(t *testing.T) {
		t.Parallel()
		s, asks, _ := tell(t)
		asked := []*ProgramAsk{asks(), asks()}
		says := []*pb.AnswerProgramRequest{asked[0].said(true), asked[1].said(true)}
		addresses := AtOnce(s.w, 2, func(i int) string {
			answer, refused := Try(s.w, s.alice.AnswerProgram, says[i])
			assert.Nil(s.w.T, refused, "a yes makes no grant yet")
			return answer.GetRedirectUri()
		})
		won := 0
		for i, k := range asked {
			if trades(s, k, addresses[i]) {
				won++
			}
		}
		Equal(t, "how many are let in", won, 1)
		assert.Len(t, programList(s.alice), 2)
	})
	t.Run("a yes and a token by hand", func(t *testing.T) {
		t.Parallel()
		s, asks, _ := tell(t)
		k := asks()
		says := k.said(true)
		s.alice.Recently()
		made := programAttackTokenByHand(s.messages, "Script")
		var address string
		refusals := AtOnce(s.w, 2, func(i int) *Refusal {
			if i == 0 {
				answer, refused := Try(s.w, s.alice.AnswerProgram, says)
				address = answer.GetRedirectUri()
				return refused
			}
			_, refused := Try(s.w, s.alice.CreateProgramToken, made)
			return refused
		})
		won := 0
		if refusals[1] == nil {
			won++
		} else {
			Equal(t, "what the token is refused for", refusals[1].Reason, refusal.ProgramGrantsTooMany)
		}
		if refusals[0] != nil {
			Equal(t, "what the yes is refused for", refusals[0].Reason, refusal.ProgramGrantsTooMany)
		} else if trades(s, k, address) {
			won++
		}
		Equal(t, "how many are let in", won, 1)
		assert.Len(t, programList(s.alice), 2)
	})
	t.Run("one ended meanwhile makes room", func(t *testing.T) {
		t.Parallel()
		s, asks, _ := tell(t)
		asks().Yes()
		third := asks()
		says := third.said(true)
		Refused(s.w, s.alice.AnswerProgram, says, connect.CodeResourceExhausted, refusal.ProgramGrantsTooMany)
		programEnds(s.alice, programList(s.alice)[0].GetGrantId())
		third.goesOn(Do(s.w, s.alice.AnswerProgram, says).GetRedirectUri())
		assert.Len(t, programList(s.alice), 2)
	})
}

// Sweeps on two servers end each grant that is over once, while others renew.
func TestAProgramIsSweptWhileItIsUsed(t *testing.T) {
	t.Parallel()
	const many = 30
	tell := func(t *testing.T) (*programStory, []*Connected, []*Connected) {
		s := programRace(t, Set("ways.programs.most_grants", 1000))
		g := s.w.Product.NewProgram("Desk Helper", ByItsAddress)
		var used, idle []*Connected
		for i := range many {
			if i%10 == 0 {
				s.w.Pass(time.Minute) // One network asks only so often in a minute.
			}
			used = append(used, g.Asks(s.alice, s.messages, programAttackReads).Yes())
			idle = append(idle, g.Asks(s.alice, s.messages, programAttackReads).Yes())
		}
		s.w.Pass(89 * Day)
		for _, c := range used {
			require.Empty(t, c.Renews())
		}
		return s, used, idle
	}
	t.Run("each ended once, beside renewals", func(t *testing.T) {
		t.Parallel()
		s, used, idle := tell(t)
		AtOnce(s.w, 2, func(i int) bool {
			if i == 0 {
				s.w.Pass(2 * Day)
				return true
			}
			for _, c := range used {
				assert.Empty(t, c.Renews(), "no live renewal is refused")
			}
			return true
		})
		s.w.Pass(time.Hour)
		for _, c := range idle {
			assert.NotEmpty(t, c.Renews())
		}
		Equal(t, "how many ends were said", len(s.w.Events.Heard("program.ended")), many)
		raceNothingBroke(s.w)
	})
	t.Run("what stays", func(t *testing.T) {
		t.Parallel()
		s, used, _ := tell(t)
		key := s.alice.Person.Code(s.alice.Person.Names[0])
		old := used[0].Copy()
		require.Empty(t, used[0].Renews())
		require.Empty(t, used[0].Renews(), "what it got is used, so the old one is a copy")
		s.w.Pass(6 * Day)
		assert.NotEmpty(t, old.Renews(), "a used token is still known after six days")
		assert.NotEmpty(t, used[0].Renews())
		s.w.Pass(40 * Day)
		require.Empty(t, used[1].Renews())
		s.alice.SignIn(key) // Her own session is over too.
		assert.Len(t, programList(s.alice), many-1)
	})
}
