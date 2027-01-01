//go:build e2e

package ways

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// Mallory sends Alice links that should put a program of his into her account, and none of them does.
func TestALinkGivesAnAccountToAStranger(t *testing.T) {
	t.Parallel()
	registers := func(s *programAttack, back string) programAttackSaid {
		return programAttackSend(s.w, s.mallory, http.MethodPost, "https://"+s.w.Product.Host+programAttackRegistersAt,
			`{"client_name":"Notes Helper","token_endpoint_auth_method":"none","redirect_uris":["`+back+`"]}`,
			http.Header{"Content-Type": {"application/json"}})
	}
	t.Run("a registered program on the web", func(t *testing.T) {
		t.Parallel()
		s := newProgramAttack(t)
		said := registers(s, "https://mallory.example/back")
		Equal(t, "the registration", said.status, http.StatusCreated)
		var made struct {
			ID string `json:"client_id"`
		}
		require.NoError(t, json.Unmarshal([]byte(said.body), &made))
		back, page := s.helper.AsksAndIsTold(s.alice, s.messages, func(v url.Values) {
			v.Set("client_id", made.ID)
			v.Set("redirect_uri", "https://mallory.example/back")
		})
		assert.Empty(t, back.Get("code"))
		assert.GreaterOrEqual(t, page.status, http.StatusBadRequest, "one that registered itself is answered on her computer")
		g := s.w.Product.NewProgram("Notes Helper", ByItsAddress)
		g.Back = "https://mallory.example/back"
		back, page = g.AsksAndIsTold(s.alice, s.messages, nil)
		assert.Empty(t, back.Get("code"))
		assert.GreaterOrEqual(t, page.status, http.StatusBadRequest, "a document with an address at another host")
		s.goesOn()
	})
	t.Run("a look-alike of a name that the staff vouched for", func(t *testing.T) {
		t.Parallel()
		s := newProgramAttack(t)
		programAttackSays(s.w.Product, s.helper.ID, pb.ProgramWord_PROGRAM_WORD_VOUCHED, "Notes Helper", "Checked")
		his := s.w.Product.NewProgram("Notes Helper", ByItsAddress)
		sees := his.Asks(s.alice, s.messages, programAttackReads).Sees()
		assert.False(t, sees.GetProgram().GetVouched(), "a name alone is not vouched for")
		assert.NotEmpty(t, sees.GetProgram().GetHost(), "his host stands with the name")
	})
	wrong := map[string]func(*programAttack, url.Values){
		"another host": func(_ *programAttack, v url.Values) { v.Set("redirect_uri", "https://mallory.example/back") },
		"another path": func(s *programAttack, v url.Values) { v.Set("redirect_uri", s.helper.Back+"/more") },
		"a user in the address": func(s *programAttack, v url.Values) {
			v.Set("redirect_uri", strings.Replace(s.helper.Back, "://", "://mallory@", 1))
		},
		"another port on another computer": func(_ *programAttack, v url.Values) {
			v.Set("redirect_uri", "http://mallory.example:8080"+appBack)
		},
		"an unknown program": func(_ *programAttack, v url.Values) { v.Set("client_id", "https://nobody.example/client.json") },
		"a wrong scope":      func(_ *programAttack, v url.Values) { v.Set("scope", "messages:everything") },
		"a wrong method":     func(_ *programAttack, v url.Values) { v.Set("code_challenge_method", "plain") },
		"a wrong service":    func(_ *programAttack, v url.Values) { v.Set("resource", "https://mallory.example") },
	}
	for name, change := range wrong {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newProgramAttack(t)
			back, page := s.helper.AsksAndIsTold(s.alice, s.messages, func(v url.Values) { change(s, v) })
			assert.Empty(t, back.Get("code"))
			if len(back) == 0 {
				assert.GreaterOrEqual(t, page.status, http.StatusBadRequest, "a page that says what is wrong")
			} else {
				assert.NotEmpty(t, back.Get("error"), "only her own computer is told what was wrong")
			}
			if page.at != nil {
				assert.NotContains(t, page.at.Host, "mallory")
			}
		})
	}
	t.Run("a good link and a no", func(t *testing.T) {
		t.Parallel()
		s := newProgramAttack(t)
		his := s.w.Product.NewProgram("Prize Helper", ByItsAddress)
		k := his.Asks(s.alice, s.messages, programAttackReads)
		sees := k.Sees()
		assert.NotEmpty(t, sees.GetProgram().GetHost())
		assert.Empty(t, sees.GetAnswerHost(), "a port on her own computer is no host")
		assert.True(t, sees.GetThisComputer(), "where the answer goes")
		Equal(t, "what his program is told", k.No(), "access_denied")
		s.goesOn()
	})
}

// Mallory reads the address that an answer to Alice's program came back to, and tries its code.
func TestAStolenCodeOfAProgramIsWorthNothing(t *testing.T) {
	t.Parallel()
	type story struct {
		*programAttack
		k    *ProgramAsk
		code string
	}
	tell := func(t *testing.T) *story {
		s := newProgramAttack(t)
		k := s.helper.Asks(s.alice, s.messages, programAttackReads)
		return &story{programAttack: s, k: k, code: programAttackCode(k)}
	}
	posts := func(s *story, form url.Values) programAttackSaid {
		return programAttackPosts(s.w.Product, s.w.newNetwork(), programAttackTokensAt, form)
	}
	parts := map[string]func(*story, url.Values){
		"no verifier":            func(_ *story, v url.Values) { v.Del("code_verifier") },
		"a wrong verifier":       func(_ *story, v url.Values) { v.Set("code_verifier", strings.Repeat("a", 64)) },
		"his own program":        func(s *story, v url.Values) { v.Set("client_id", s.w.Product.NewProgram("His", ByItsAddress).ID) },
		"another return address": func(_ *story, v url.Values) { v.Set("redirect_uri", "http://127.0.0.1:1/other") },
		"another service":        func(s *story, v url.Values) { v.Set("resource", s.w.Product.AddProgramService("Calendar").Server.URL) },
	}
	for name, change := range parts {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := tell(t)
			form := programAttackTrade(s.k, s.code)
			change(s, form)
			assert.GreaterOrEqual(t, posts(s, form).status, http.StatusBadRequest)
			right := posts(s, programAttackTrade(s.k, s.code))
			Equal(t, "the real program right after", right.status, http.StatusOK)
		})
	}
	t.Run("twice", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		c, refused := s.k.trades(t.Context(), s.code)
		require.Nil(t, refused)
		posts(s, programAttackTrade(s.k, s.code)).isRefused(s.w, "the second trade", http.StatusBadRequest, "invalid_grant")
		programDead(c, "after the code was traded twice")
		assert.NotEmpty(t, s.w.Post.To("alice@example.com"), "Alice reads of it")
		assert.Positive(t, programAttackMails(s.alice, "program_ended"))
	})
	t.Run("after a minute", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		s.w.Pass(programAttackMinute)
		posts(s, programAttackTrade(s.k, s.code)).isRefused(s.w, "a code a minute old", http.StatusBadRequest, "invalid_grant")
	})
	t.Run("a code of another product", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		other := s.w.Another("Quay", Setting{"ways.programs.on", true})
		said := programAttackPosts(other, s.w.newNetwork(), programAttackTokensAt, programAttackTrade(s.k, s.code))
		assert.GreaterOrEqual(t, said.status, http.StatusBadRequest)
		Equal(t, "the real program", posts(s, programAttackTrade(s.k, s.code)).status, http.StatusOK)
	})
}

// A program's token is shown to whoever it was not made for, and is worth nothing there.
func TestATokenIsShownWhereItIsNotFor(t *testing.T) {
	t.Parallel()
	t.Run("each service", func(t *testing.T) {
		t.Parallel()
		s := newProgramAttack(t)
		other := s.w.Another("Quay", Setting{"ways.programs.on", true})
		calendar := s.w.Product.AddProgramService("Calendar")
		elsewhere := other.AddProgramService("Messages")
		removed := s.w.Product.AddProgramService("Notes")
		id, secret := removed.Row.GetResourceServerId(), removed.Secret
		owner := programAttackStaff(s.w.Product)
		Do(s.w, owner.DeleteProjectResourceServer, &pb.DeleteProjectResourceServerRequest{
			ProjectId: s.w.Product.ID, ResourceServerId: id,
		})
		programAttackIsNothing(s.w, "asked about by the calendar", programAttackAsks(calendar, s.works.Access))
		programAttackIsNothing(s.w, "asked about by another product", programAttackAsks(elsewhere, s.works.Access))
		gone := programAttackAsksAs(s.w.Product, id, secret, s.works.Access, s.w.newNetwork())
		Equal(t, "a removed service", gone.status, http.StatusUnauthorized)
		s.goesOn()
	})
	t.Run("every call of the contract", func(t *testing.T) {
		t.Parallel()
		s := newProgramAttack(t)
		methods := pb.File_identity_v1_identity_proto.Services().ByName("IdentityService").Methods()
		for i := range methods.Len() {
			name := string(methods.Get(i).Name())
			for _, token := range []string{s.works.Access, s.works.Refresh} {
				header := http.Header{}
				header.Set("Content-Type", "application/json")
				header.Set("Authorization", "Bearer "+token)
				header.Set("X-Forwarded-For", s.w.newNetwork())
				said := programAttackSend(s.w, nil, http.MethodPost,
					"https://"+s.w.Product.Host+"/identity.v1.IdentityService/"+name, "{}", header)
				assert.GreaterOrEqual(t, said.status, http.StatusBadRequest, name)
				assert.NotContains(t, said.body, s.alice.Person.ID, name+": nothing says whose it is")
				assert.NotContains(t, said.body, "alice@", name+": nothing says whose it is")
			}
		}
		s.goesOn()
	})
	t.Run("one company for another", func(t *testing.T) {
		t.Parallel()
		s := newProgramAttack(t)
		acme := raceAcme(s.w)
		beta := s.w.Company("Beta", s.w.Person("carol@beta.example"), "beta.example")
		bob := raceBob(acme)
		acme.Admin().SetRule(programAttackTakes())
		c := s.helper.Asks(bob, s.messages, programAttackReads).Yes(InCompany(acme))
		Equal(t, "what reading answers", c.Calls(programAttackReads), http.StatusOK)
		assert.NotEqual(t, beta.ID, s.messages.last().Tenant, "worth nothing where the service asks for Beta")
		Equal(t, "the company the service is told", s.messages.last().Tenant, acme.ID)
	})
	t.Run("a person's own tokens at a service", func(t *testing.T) {
		t.Parallel()
		s := newProgramAttack(t)
		programAttackIsNothing(s.w, "a person's access token", programAttackAsks(s.messages, s.alice.Access))
		programAttackIsNothing(s.w, "a person's refresh token", programAttackAsks(s.messages, s.alice.Refresh))
	})
	t.Run("the parts of a token changed one by one", func(t *testing.T) {
		t.Parallel()
		s := newProgramAttack(t)
		parts := strings.Split(s.works.Access, ".")
		require.Len(t, parts, 3)
		for i := range parts {
			changed := slices.Clone(parts)
			first := "A"
			if strings.HasPrefix(changed[i], first) {
				first = "B"
			}
			changed[i] = first + changed[i][1:]
			programAttackIsNothing(s.w, "a token with a part changed", programAttackAsks(s.messages, strings.Join(changed, ".")))
		}
		programAttackIsAlive(s.messages, "the token as it was", s.works.Access)
	})
}

// Mallory leaves, with a program on his own computer that holds a minute-old token, and nothing brings it back.
func TestAGrantOutlivesWhatItHungOn(t *testing.T) {
	t.Parallel()
	type story struct {
		w              *World
		messages       *ProgramService
		acme           *Company
		admin          *Visit
		mallory        *Device
		g              *Program
		works          *Connected
		traded, polled *ProgramAsk
		code, group    string
	}
	tell := func(t *testing.T) *story {
		w := New(t, Set("ways.programs.on", true), Set("ways.programs.codes", true), Servers(2))
		s := &story{w: w, messages: w.Product.AddProgramService("Messages"), acme: raceAcme(w)}
		s.admin = s.acme.Admin()
		// An address of his own: one at Acme's domain is Acme's to take back with his place.
		s.mallory = attackMember(s.acme, "mallory@example.net", identity.RoleMember)
		s.group = programAttackGroup(s.admin, "Reporters", s.mallory)
		s.admin.SetRule(programAttackTakes(func(r *pb.ProgramRule) { r.GroupIds = []string{s.group} }))
		s.g = w.Product.NewProgram("His Helper", ByItsAddress).AlsoShowsCodes()
		s.works = s.g.Asks(s.mallory, s.messages, programAttackReads).Yes(InCompany(s.acme))
		s.traded = s.g.Asks(s.mallory, s.messages, programAttackReads)
		s.code = programAttackCode(s.traded, InCompany(s.acme))
		s.polled = s.g.AsksWithACode(s.mallory, s.messages, programAttackReads)
		Do(w, s.mallory.AnswerProgram, s.polled.said(true, InCompany(s.acme)))
		return s
	}
	place := func(s *story) {
		s.admin.Device.Recently()
		Do(s.w, s.admin.RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: s.acme.ID, UserId: s.mallory.Person.ID})
	}
	causes := map[string]func(*story){
		"his place": place,
		"his password": func(s *story) {
			s.mallory.SetPassword("A long secret of his 19!")
		},
		"his account": func(s *story) {
			staff := s.w.Product.Staff(identity.RoleAdmin)
			Do(s.w, staff.DeactivateUser, &pb.DeactivateUserRequest{UserId: s.mallory.Person.ID, Reason: "He left"})
		},
		"the word of the company": func(s *story) {
			s.admin.Device.Recently()
			Do(s.w, s.admin.SetTenantProgram, &pb.SetTenantProgramRequest{
				TenantId: s.acme.ID, ClientId: s.g.ID, Word: pb.ProgramWord_PROGRAM_WORD_REFUSED,
			})
		},
		"the word of the staff": func(s *story) {
			programAttackSays(s.w.Product, s.g.ID, pb.ProgramWord_PROGRAM_WORD_REFUSED, "", "It copies mail")
		},
		"his group": func(s *story) { programAttackLeft(s.admin, s.group, s.mallory) },
	}
	dead := func(s *story, what string) {
		s.w.T.Helper()
		s.w.Clock.Pass(programAttackKeeps)
		for range 2 {
			programAttackIsNothing(s.w, what+": the token", programAttackAsks(s.messages, s.works.Access))
		}
		assert.NotEmpty(s.w.T, s.works.Renews(), what+": a renewal")
		_, refused := s.traded.trades(s.w.T.Context(), s.code)
		assert.NotNil(s.w.T, refused, what+": a code not traded yet")
		s.w.Clock.Pass(s.polled.every)
		_, refused = s.polled.polls(s.w.T.Context())
		assert.NotNil(s.w.T, refused, what+": a code still polled")
	}
	for name, cause := range causes {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := tell(t)
			cause(s)
			dead(s, name)
		})
	}
	t.Run("a place given again", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		place(s)
		s.w.Pass(10 * time.Minute) // Nobody is invited again a moment later.
		s.mallory.Renew()
		attackPlace(s.acme, s.mallory, identity.RoleMember)
		assert.NotEmpty(t, s.works.Renews(), "coming back brings nothing")
		programAttackIsNothing(s.w, "the old token", programAttackAsks(s.messages, s.works.Access))
	})
	t.Run("longer life by renewing", func(t *testing.T) {
		t.Parallel()
		s := newProgramAttack(t, Set("ways.programs.longest_days", 10))
		assert.NotEmpty(t, s.works.Renews("messages:delete"), "no scope that it never had")
		s.w.Pass(9 * Day)
		require.Empty(t, s.works.Renews())
		s.w.Pass(2 * Day)
		assert.NotEmpty(t, s.works.Renews(), "the end is counted from the yes")
	})
}

// Mallory has a copy of the refresh token of Alice's program, and either of them renews first.
func TestARefreshTokenIsCopied(t *testing.T) {
	t.Parallel()
	tell := func(t *testing.T) (*programAttack, *Connected) {
		s := newProgramAttack(t)
		return s, s.works.Copy()
	}
	over := func(s *programAttack, copied *Connected) {
		s.w.T.Helper()
		programDead(s.works, "the owner's side")
		programDead(copied, "the copy's side")
		assert.Positive(s.w.T, programAttackMails(s.alice, "program_ended"), "Alice is mailed")
	}
	t.Run("within a minute, then an older one", func(t *testing.T) {
		t.Parallel()
		s, copied := tell(t)
		require.Empty(t, s.works.Renews())
		require.Empty(t, copied.Renews(), "within a minute the copy is answered")
		s.w.Pass(Day)
		old := s.works.Copy()
		old.Refresh = copied.Refresh
		require.Empty(t, old.Renews())
		require.Empty(t, old.Renews())
		s.w.Pass(2 * time.Minute)
		assert.NotEmpty(t, copied.Renews())
		over(s, old)
	})
	t.Run("after a minute", func(t *testing.T) {
		t.Parallel()
		s, copied := tell(t)
		require.Empty(t, s.works.Renews())
		require.Empty(t, s.works.Renews())
		s.w.Pass(2 * time.Minute)
		assert.NotEmpty(t, copied.Renews())
		over(s, copied)
	})
	t.Run("after a minute, while the owner has not used what it got", func(t *testing.T) {
		t.Parallel()
		s, copied := tell(t)
		require.Empty(t, s.works.Renews())
		s.w.Pass(2 * time.Minute)
		require.Empty(t, copied.Renews(), "it looks like an answer that was lost")
		assert.NotEmpty(t, s.works.Renews(), "the owner's next renewal finds it")
		over(s, copied)
	})
	t.Run("days later, and the owner comes back after a week more", func(t *testing.T) {
		t.Parallel()
		s, copied := tell(t)
		require.Empty(t, s.works.Renews())
		s.w.Pass(5 * Day)
		require.Empty(t, copied.Renews(), "it looks like an answer that was lost")
		require.Empty(t, copied.Renews())
		s.w.Pass(8 * Day) // The sweep has deleted the tokens that were used long ago.
		require.Empty(t, copied.Renews())
		assert.NotEmpty(t, s.works.Renews(), "the owner's next renewal finds it")
		over(s, copied)
	})
	t.Run("the copy first, and not again", func(t *testing.T) {
		t.Parallel()
		s, copied := tell(t)
		require.Empty(t, copied.Renews())
		s.w.Pass(2 * time.Minute)
		require.Empty(t, s.works.Renews(), "what the copy got is taken back")
		assert.NotEmpty(t, copied.Renews())
		over(s, copied)
	})
	t.Run("the copy first", func(t *testing.T) {
		t.Parallel()
		s, copied := tell(t)
		require.Empty(t, copied.Renews())
		require.Empty(t, copied.Renews())
		s.w.Pass(2 * time.Minute)
		assert.NotEmpty(t, s.works.Renews(), "the owner's next renewal finds it")
		over(s, copied)
	})
	t.Run("six days later", func(t *testing.T) {
		t.Parallel()
		s, copied := tell(t)
		require.Empty(t, s.works.Renews())
		require.Empty(t, s.works.Renews())
		s.w.Pass(6 * Day)
		assert.NotEmpty(t, copied.Renews())
		over(s, copied)
	})
	t.Run("another client, product and service", func(t *testing.T) {
		t.Parallel()
		s, copied := tell(t)
		his := s.w.Product.NewProgram("His Helper", ByItsAddress)
		other := s.w.Another("Quay", Setting{"ways.programs.on", true})
		calendar := s.w.Product.AddProgramService("Calendar")
		posts := func(p *Product, form url.Values) programAttackSaid {
			return programAttackPosts(p, s.w.newNetwork(), programAttackTokensAt, form)
		}
		form := programAttackRenewal(his, s.messages, copied.Refresh)
		assert.GreaterOrEqual(t, posts(s.w.Product, form).status, http.StatusBadRequest, "another program")
		form = programAttackRenewal(s.helper, s.messages, copied.Refresh)
		assert.GreaterOrEqual(t, posts(other, form).status, http.StatusBadRequest, "another product")
		form = programAttackRenewal(s.helper, calendar, copied.Refresh)
		assert.GreaterOrEqual(t, posts(s.w.Product, form).status, http.StatusBadRequest, "another service")
		s.goesOn()
	})
	t.Run("the audit line and the event", func(t *testing.T) {
		t.Parallel()
		s, copied := tell(t)
		require.Empty(t, s.works.Renews())
		require.Empty(t, s.works.Renews())
		s.w.Pass(2 * time.Minute)
		require.NotEmpty(t, copied.Renews())
		s.w.Settle()
		Equal(t, "the audit lines", programAttackLines(s.w, "program_renewal_reused"), 1)
		assert.Len(t, s.w.Events.Heard("program.ended"), 1)
	})
}

// Mallory guesses the codes that are shown on other people's screens, and asks for codes without end.
func TestCodesOnAScreenAreGuessed(t *testing.T) {
	t.Parallel()
	type story struct {
		*programAttack
		screen *Program
		k      *ProgramAsk
	}
	tell := func(t *testing.T) *story {
		s := newProgramAttack(t, Set("ways.programs.codes", true))
		screen := s.w.Product.NewProgram("Screen Helper", ByItsAddress).ShowsCodes()
		programNames(s.mallory)
		return &story{programAttack: s, screen: screen, k: screen.AsksWithACode(s.alice, s.messages, programAttackReads)}
	}
	guess := func(s *story, d *Device, i int) *Refusal {
		letters := "BCDFGHJKLMNPQRSTVWXZ"
		code := "ZZZZ-ZZ" + string(letters[i/len(letters)%len(letters)]) + string(letters[i%len(letters)])
		_, refused := Try(s.w, d.GetAskingProgram, &pb.GetAskingProgramRequest{Asked: &pb.GetAskingProgramRequest_Code{Code: code}})
		return refused
	}
	stopped := func(s *story, d *Device, network func() string) {
		s.w.T.Helper()
		for i := range 100 {
			d.Network = network()
			refused := guess(s, d, i)
			require.NotNil(s.w.T, refused)
			if refused.Reason == refusal.ProgramCodeTries || refused.Reason == refusal.ProgramsAskTooOften {
				return
			}
			Equal(s.w.T, "what a wrong code is refused for", refused.Reason, refusal.ProgramCodeWrong)
		}
		s.w.T.Error("a hundred wrong codes were all answered")
	}
	t.Run("by one account", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		stopped(s, s.mallory, s.w.newNetwork)
		assert.NotNil(t, s.k.Sees(), "Alice is not held up")
	})
	t.Run("from one network", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		one := s.w.newNetwork()
		stopped(s, s.mallory, func() string { return one })
		s.k.Yes()
	})
	never := func(s *story, what string, k *ProgramAsk, who *Device) {
		s.w.T.Helper()
		_, theirs := Try(s.w, who.GetAskingProgram, k.asked())
		require.NotNil(s.w.T, theirs)
		attackAlike(s.w, what, theirs, guess(s, who, 7))
	}
	t.Run("a code of another product", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		other := s.w.Another("Quay", Setting{"ways.programs.on", true}, Setting{"ways.programs.codes", true})
		never(s, "a code of another product", s.k, other.Person("eve@example.net").SignUp())
	})
	t.Run("one that ran out", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		s.w.Pass(s.k.lasts + programAttackMinute)
		s.mallory.Renew()
		never(s, "a code that ran out", s.k, s.mallory)
	})
	t.Run("one that somebody else opened", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		s.k.Sees()
		never(s, "a code that Alice opened", s.k, s.mallory)
	})
	t.Run("a poll with a guessed code, and a thousand polls and requests", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		network := s.w.newNetwork()
		posts := func(path string, form url.Values) programAttackSaid {
			return programAttackPosts(s.w.Product, network, path, form)
		}
		polled := posts(programAttackTokensAt, programAttackPoll(s.screen, "guessed"))
		polled.isRefused(s.w, "a guessed code", http.StatusBadRequest, "invalid_grant")
		limited := 0
		for range 1000 {
			if posts(programAttackCodesAt, url.Values{
				"client_id": {s.screen.id()}, "resource": {s.messages.Server.URL}, "scope": {programAttackReads},
			}).status >= http.StatusBadRequest {
				limited++
			}
			posts(programAttackTokensAt, programAttackPoll(s.screen, "guessed"))
		}
		assert.Greater(t, limited, 500, "one network asks only so many codes")
		s.k.Yes()
	})
}

// Mallory shows a code of his own to Alice and asks her to type it, and the page tells her what she would do.
func TestACodeIsSentByMail(t *testing.T) {
	t.Parallel()
	tell := func(t *testing.T) (*programAttack, *ProgramAsk) {
		s := newProgramAttack(t, Set("ways.programs.codes", true))
		his := s.w.Product.NewProgram("Screen Helper", ByItsAddress).ShowsCodes()
		return s, his.AsksWithACode(s.mallory, s.messages, programAttackReads)
	}
	t.Run("a code in the address of the page", func(t *testing.T) {
		t.Parallel()
		s, k := tell(t)
		page := programAttackOpens(s.alice, "https://"+s.w.Product.Host+programAttackCodePage+"?user_code="+url.QueryEscape(k.Code))
		assert.NotContains(t, page.body, k.Code, "no field is filled from the address")
	})
	t.Run("what the page says", func(t *testing.T) {
		t.Parallel()
		s, k := tell(t)
		sees := Do(s.w, s.alice.GetAskingProgram, k.asked())
		assert.True(t, sees.GetByCode())
		assert.NotEmpty(t, sees.GetAskedFrom(), "where the program is")
		assert.NotNil(t, sees.GetAskedAt())
		assert.NotEmpty(t, sees.GetService().GetScopes(), "what it may do")
		page := programAttackOpens(s.alice, "https://"+s.w.Product.Host+programAttackCodePage)
		assert.Contains(t, strings.ToLower(page.body), "sent", "nobody should type a code that was sent")
	})
	t.Run("from another network than hers", func(t *testing.T) {
		t.Parallel()
		s, k := tell(t)
		sees := Do(s.w, s.alice.GetAskingProgram, k.asked())
		assert.NotContains(t, sees.GetAskedFrom(), s.alice.Network)
	})
	t.Run("a company without codes", func(t *testing.T) {
		t.Parallel()
		s, k := tell(t)
		acme := raceAcme(s.w)
		bob := raceBob(acme)
		acme.Admin().SetRule(programAttackTakes(func(r *pb.ProgramRule) { r.CodesAllowed = false }))
		programNames(bob)
		sees := Do(s.w, bob.GetAskingProgram, k.asked())
		assert.NotEqual(t, pb.ProgramPlaceState_PROGRAM_PLACE_STATE_OPEN, programAttackState(sees, acme.ID))
	})
}

// A program's address, its document or its keys lead the product's server inside, and it connects to nothing there.
func TestAProgramsAddressLeadsInside(t *testing.T) {
	t.Parallel()
	refused := func(s *programAttack, client string) string {
		s.w.T.Helper()
		back, page := s.helper.AsksAndIsTold(s.alice, s.messages, func(v url.Values) { v.Set("client_id", client) })
		assert.Empty(s.w.T, back.Get("code"))
		assert.GreaterOrEqual(s.w.T, page.status, http.StatusBadRequest, "no program")
		return page.says()
	}
	t.Run("each address", func(t *testing.T) {
		t.Parallel()
		s := newProgramAttack(t)
		names := programAttackLeads(s.w)
		inside := newProgramAttackInside(s.w)
		var said []string
		for i, to := range []string{"127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.1.1", "169.254.169.254"} {
			host := "inside" + strconv.Itoa(i) + ".example"
			names.lead(host, to)
			said = append(said, refused(s, "https://"+host+":"+inside.port+"/client.json"))
		}
		for _, one := range said[1:] {
			Equal(t, "what Mallory reads for each", one, said[0])
		}
		names.lead("later.example", "203.0.113.9", "127.0.0.1")
		refused(s, "https://later.example:"+inside.port+"/client.json")
		Equal(t, "who came inside", inside.came.Load(), int64(0))
	})
	documents := map[string]http.HandlerFunc{
		"a document that redirects": func(rw http.ResponseWriter, r *http.Request) {
			http.Redirect(rw, r, "https://127.0.0.1/client.json", http.StatusFound)
		},
		"a document over 64 KiB": func(rw http.ResponseWriter, _ *http.Request) {
			_, _ = rw.Write([]byte(`{"client_name":"` + strings.Repeat("a", 1<<17) + `"}`))
		},
		"a document that never ends": func(rw http.ResponseWriter, r *http.Request) {
			for r.Context().Err() == nil {
				if _, err := rw.Write([]byte(" ")); err != nil {
					return
				}
			}
		},
		"a document that takes a minute": func(_ http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(time.Minute):
			}
		},
		"no JSON": func(rw http.ResponseWriter, _ *http.Request) { _, _ = rw.Write([]byte("hello")) },
		"another address": func(rw http.ResponseWriter, _ *http.Request) {
			_, _ = rw.Write([]byte(`{"client_id":"https://a.example/c"}`))
		},
	}
	for name, document := range documents {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newProgramAttack(t)
			server := s.w.Outside.Serve("evil.example", document)
			refused(s, server.URL+"/client.json")
			s.goesOn()
		})
	}
	t.Run("keys inside", func(t *testing.T) {
		t.Parallel()
		s := newProgramAttack(t)
		names := programAttackLeads(s.w)
		inside := newProgramAttackInside(s.w)
		names.lead("keys.example", "127.0.0.1")
		var client string
		server := s.w.Outside.Serve("evil.example", http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			programJSON(rw, http.StatusOK, map[string]any{
				"client_id": client, "client_name": "His", "token_endpoint_auth_method": "private_key_jwt",
				"redirect_uris": []string{s.helper.Back}, "jwks_uri": "https://keys.example:" + inside.port + "/keys.json",
			})
		}))
		client = server.URL + "/client.json"
		said := programAttackPosts(s.w.Product, s.w.newNetwork(), programAttackTokensAt, url.Values{
			"grant_type": {"refresh_token"}, "refresh_token": {"none"}, "client_id": {client}, "resource": {s.messages.Server.URL},
			"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {"a.b.c"},
		})
		assert.GreaterOrEqual(t, said.status, http.StatusBadRequest)
		Equal(t, "who came inside", inside.came.Load(), int64(0))
	})
	t.Run("a host that goes away", func(t *testing.T) {
		t.Parallel()
		s := newProgramAttack(t)
		s.helper.Server.Is(Gone)
		s.w.Pass(time.Hour)
		require.Empty(t, s.works.Renews(), "an hour without its document")
		s.w.Pass(2 * Day)
		s.helper.Server.Is(Well)
		require.Empty(t, s.works.Renews(), "two days later")
	})
	t.Run("a thousand requests at once", func(t *testing.T) {
		t.Parallel()
		s := newProgramAttack(t)
		var fetched atomic.Int64
		server := s.w.Outside.Serve("evil.example", http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			fetched.Add(1)
			rw.WriteHeader(http.StatusNotFound)
		}))
		address := "https://" + s.w.Product.Host + programAttackAsksAt + "?response_type=code&client_id=" +
			url.QueryEscape(server.URL+"/client.json")
		statuses := AtOnce(s.w, 1000, func(int) int {
			return programAttackSend(s.w, s.mallory, http.MethodGet, address, "", nil).status
		})
		assert.NotContains(t, statuses, http.StatusOK)
		assert.LessOrEqual(t, fetched.Load(), int64(2), "one address is fetched once")
		s.goesOn()
	})
}

// Mallory registers programs without end, and the product stays usable and throws away what nobody said yes to.
func TestRegistrationsFlood(t *testing.T) {
	t.Parallel()
	registers := func(s *programAttack, network, name string) programAttackSaid {
		header := http.Header{"Content-Type": {"application/json"}, "X-Forwarded-For": {network}}
		body := `{"client_name":"` + name + `","token_endpoint_auth_method":"none","redirect_uris":["` + s.w.programBack() + `"]}`
		return programAttackSend(s.w, nil, http.MethodPost, "https://"+s.w.Product.Host+programAttackRegistersAt, body, header)
	}
	kept := func(s *programAttack, from string, n int) (taken int) {
		for range n {
			if registers(s, from, "Flood").status < http.StatusBadRequest {
				taken++
			}
		}
		return taken
	}
	t.Run("one network", func(t *testing.T) {
		t.Parallel()
		s := newProgramAttack(t, Set("ways.programs.registrations_an_hour", 10))
		assert.LessOrEqual(t, kept(s, s.w.newNetwork(), 100), 10)
		s.w.Product.NewProgram("Other Helper", ByItsAddress).Asks(s.alice, s.messages, programAttackReads).Yes()
	})
	t.Run("many networks", func(t *testing.T) {
		t.Parallel()
		s := newProgramAttack(t, Set("ways.programs.registrations_an_hour", 10))
		for range 20 {
			assert.LessOrEqual(t, kept(s, s.w.newNetwork(), 15), 10)
		}
		s.goesOn()
	})
	t.Run("too large, and a name of a thousand letters", func(t *testing.T) {
		t.Parallel()
		s := newProgramAttack(t)
		for _, size := range []int{1000, 1 << 20} {
			said := registers(s, s.w.newNetwork(), strings.Repeat("a", size))
			assert.GreaterOrEqual(t, said.status, http.StatusBadRequest, size)
		}
		s.goesOn()
	})
	t.Run("after a day", func(t *testing.T) {
		t.Parallel()
		s := newProgramAttack(t)
		his := s.w.Product.NewProgram("Unused", ByRegistration)
		require.NoError(t, his.meets(t.Context(), s.messages))
		s.w.Pass(2 * Day)
		back, page := his.AsksAndIsTold(s.alice, s.messages, nil)
		assert.True(t, page.status >= http.StatusBadRequest || back.Get("error") != "", "it is gone")
	})
	t.Run("one with a live grant after ninety days", func(t *testing.T) {
		t.Parallel()
		s := newProgramAttack(t)
		c := s.w.Product.NewProgram("Used", ByRegistration).Asks(s.alice, s.messages, programAttackReads).Yes()
		for range 3 {
			s.w.Pass(30 * Day)
			require.Empty(t, c.Renews())
		}
	})
}

// Mallory gives a program, a scope and a note texts that try to look like something else on the pages and in the mails.
func TestThePageOfAProgramIsDressedUp(t *testing.T) {
	t.Parallel()
	texts := map[string]string{
		"tags": "<b>Notes</b>", "line breaks": "Notes\nAllowed by Acme", "direction letters": "Notes \u202egro.emca",
		"an address": "https://mallory.example", "two hundred letters": strings.Repeat("Notes ", 34),
	}
	plain := func(t *testing.T, where, got string) {
		t.Helper()
		assert.NotContains(t, got, "\n", where)
		assert.NotContains(t, got, "\u202e", where)
	}
	for name, text := range texts {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newProgramAttack(t)
			acme := raceAcme(s.w)
			bob := raceBob(acme)
			acme.Admin().SetRule(programAttackTakes(func(r *pb.ProgramRule) { r.Allowed = pb.ProgramsAllowed_PROGRAMS_ALLOWED_LISTED }))
			g := s.w.Product.NewProgram(text, ByItsAddress)
			// A name of plain characters is put to the person as text. One that no page can show as it is is refused.
			_ = g.meetsBeside(bob, s.messages)
			require.NotEmpty(t, g.known().Authorize, "where the program asks")
			k, address := g.wants(bob, s.messages, []string{programAttackReads}, nil)
			page, to, err := k.opens(address)
			require.NoError(t, err)
			if k.RequestID == "" {
				assert.True(t, to != "" || page.status >= http.StatusBadRequest, "a refusal says so")
			} else {
				sees := k.Sees()
				plain(t, "the page", sees.GetProgram().GetName())
				Try(s.w, bob.AskTenantForProgram, &pb.AskTenantForProgramRequest{
					RequestId: sees.GetRequestId(), TenantId: acme.ID, Note: text,
				})
				for _, p := range Do(s.w, acme.Admin().ListTenantPrograms, &pb.ListTenantProgramsRequest{TenantId: acme.ID}).GetPrograms() {
					plain(t, "the list", p.GetProgram().GetName())
					for _, wish := range p.GetWishes() {
						assert.NotContains(t, wish.GetNote(), "\u202e", "the note in the list")
					}
				}
				s.w.Settle()
				for _, letter := range s.w.Post.To("alice@acme.example") {
					assert.NotContains(t, letter.HTML, "<b>Notes</b>")
					assert.NotContains(t, letter.HTML+letter.Text, "\u202egro")
				}
			}
			owner := programAttackStaff(s.w.Product)
			set := proto.CloneOf(s.messages.Row.GetSettings())
			set.Scopes[0].Labels["en"] = text
			_, refused := Try(s.w, owner.UpdateProjectResourceServer, &pb.UpdateProjectResourceServerRequest{
				ProjectId: s.w.Product.ID, ResourceServerId: s.messages.Row.GetResourceServerId(), Settings: set,
				ExpectedRevision: s.messages.Row.GetRevision(),
			})
			if refused == nil {
				sees := s.helper.Asks(s.alice, s.messages, programAttackReads).Sees()
				for _, scope := range sees.GetService().GetScopes() {
					plain(t, "a label", scope.GetLabel())
				}
			}
		})
	}
	t.Run("the headers of both pages", func(t *testing.T) {
		t.Parallel()
		s := newProgramAttack(t)
		for _, path := range []string{"/oauth/consent", programAttackCodePage} {
			page := programAttackOpens(s.alice, "https://"+s.w.Product.Host+path)
			assert.Contains(t, page.header.Get("Content-Security-Policy"), "frame-ancestors 'none'", path)
			assert.Contains(t, page.header.Get("Cache-Control"), "no-store", path)
			Equal(t, path+": the address sent on", page.header.Get("Referrer-Policy"), "no-referrer")
			assert.NotContains(t, page.body, `src="http`, path+": nothing from another site")
		}
	})
	t.Run("a state and a return address with text", func(t *testing.T) {
		t.Parallel()
		s := newProgramAttack(t)
		const text = `"><script>alert(1)</script>`
		for _, field := range []string{"state", "redirect_uri"} {
			require.NoError(t, s.helper.meetsBeside(s.alice, s.messages))
			k, address := s.helper.wants(s.alice, s.messages, []string{programAttackReads}, func(v url.Values) {
				v.Set(field, text)
			})
			page, _, err := k.opens(address)
			require.NoError(t, err)
			assert.NotContains(t, page.text, "<script>alert", field)
		}
	})
}

// Alice opened a request, and it is not there for anybody else, nor for a session that may not answer it.
func TestALinkOfOneHumanIsOpenedByAnother(t *testing.T) {
	t.Parallel()
	opened := func(t *testing.T) (*programAttack, *ProgramAsk) {
		s := newProgramAttack(t)
		k := s.helper.Asks(s.alice, s.messages, programAttackReads)
		k.Sees()
		return s, k
	}
	t.Run("read, answered and asked by Bob", func(t *testing.T) {
		t.Parallel()
		s, k := opened(t)
		bob := s.w.Person("bob@example.org").SignUp()
		programAttackNotThere(s.w, "Alice's request", programAttackAsker(bob), k.RequestID)
		Refused(s.w, bob.AskTenantForProgram, &pb.AskTenantForProgramRequest{RequestId: k.RequestID, TenantId: identity.NewID()},
			connect.CodeNotFound, refusal.ProgramRequestUnknown)
		k.Yes()
	})
	t.Run("Mallory's own request, sent to Alice", func(t *testing.T) {
		t.Parallel()
		s := newProgramAttack(t)
		k := s.helper.Asks(s.mallory, s.messages, programAttackReads)
		k.Sees()
		programAttackNotThere(s.w, "Mallory's request", programAttackAsker(s.alice), k.RequestID)
	})
	t.Run("one that ran out", func(t *testing.T) {
		t.Parallel()
		s, k := opened(t)
		s.w.Pass(time.Hour)
		s.alice.Renew()
		programAttackNotThere(s.w, "a request that ran out", programAttackAsker(s.alice), k.RequestID)
	})
	t.Run("signed out", func(t *testing.T) {
		t.Parallel()
		s, k := opened(t)
		asker := programAttackAsker(s.alice)
		s.alice.SignOut()
		_, refused := Try(s.w, asker.GetAskingProgram, k.asked())
		require.NotNil(t, refused)
		Equal(t, "what a session that is over is told", refused.Code, connect.CodeUnauthenticated)
	})
}

// An admin who may change people only cannot let themself in by a group, and no rule names a group that is not theirs.
func TestAGroupOpensMoreThanItsAdminMay(t *testing.T) {
	t.Parallel()
	type story struct {
		*programAttack
		acme  *Company
		admin *Visit
		bob   *Device
		group string
	}
	tell := func(t *testing.T) *story {
		s := newProgramAttack(t)
		acme := raceAcme(s.w)
		bob := raceBob(acme)
		admin := acme.Admin()
		group := programAttackGroup(admin, "Reporters")
		admin.SetRule(programAttackTakes(func(r *pb.ProgramRule) { r.GroupIds = []string{group} }))
		return &story{programAttack: s, acme: acme, admin: admin, bob: bob, group: group}
	}
	state := func(s *story) pb.ProgramPlaceState {
		s.w.T.Helper()
		return programAttackState(s.helper.Asks(s.bob, s.messages, programAttackReads).Sees(), s.acme.ID)
	}
	const open = pb.ProgramPlaceState_PROGRAM_PLACE_STATE_OPEN
	t.Run("an admin for people alone", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		dana := attackMember(s.acme, "dana@acme.example", identity.RoleAdmin, identity.DutyPeople)
		visit := dana.Enter(s.acme)
		dana.Recently()
		_, joined := Try(s.w, visit.ChangeTenantGroupMembers, &pb.ChangeTenantGroupMembersRequest{
			TenantId: s.acme.ID, GroupId: s.group, AddUserIds: programAttackIDs([]*Device{dana}),
		})
		require.NotNil(t, joined, "who is in a group that the rule names is for those with the duty for security")
		Equal(t, "why they may not join", joined.Reason, refusal.CallerTenantDuty)
		rule := Do(s.w, visit.GetTenantRule, &pb.GetTenantRuleRequest{TenantId: s.acme.ID}).GetRule()
		changed := proto.CloneOf(rule)
		changed.Programs.GroupIds = []string{programAttackGroup(visit, "Hers", dana)}
		_, refused := Try(s.w, visit.SetTenantRule, &pb.SetTenantRuleRequest{Rule: changed, ExpectedVersion: rule.GetVersion()})
		require.NotNil(t, refused, "the rule is for those with the duty for security")
	})
	t.Run("out of the group while a program works", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		programAttackJoins(s.admin, s.group, s.bob)
		c := s.helper.Asks(s.bob, s.messages, programAttackReads).Yes(InCompany(s.acme))
		programAttackLeft(s.admin, s.group, s.bob)
		programDead(c, "out of the group")
		assert.NotEqual(t, open, state(s))
	})
	t.Run("a group that is gone, and another company's", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		beta := s.w.Company("Beta", s.w.Person("carol@beta.example"), "beta.example")
		theirs := programAttackGroup(beta.Admin(), "Theirs")
		gone := programAttackGroup(s.admin, "Gone")
		s.admin.Device.Recently()
		Do(s.w, s.admin.RemoveTenantGroup, &pb.RemoveTenantGroupRequest{TenantId: s.acme.ID, GroupId: gone})
		rule := Do(s.w, s.admin.GetTenantRule, &pb.GetTenantRuleRequest{TenantId: s.acme.ID}).GetRule()
		for name, group := range map[string]string{"another company's": theirs, "a gone one": gone, "none at all": identity.NewID()} {
			changed := proto.CloneOf(rule)
			changed.Programs.GroupIds = []string{group}
			s.admin.Device.Recently()
			_, refused := Try(s.w, s.admin.SetTenantRule, &pb.SetTenantRuleRequest{Rule: changed, ExpectedVersion: rule.GetVersion()})
			assert.NotNil(t, refused, name)
		}
	})
}
