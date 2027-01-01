//go:build e2e

package ways

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// is ended from her list.
func TestAProgramActsForSomebody(t *testing.T) {
	t.Parallel()
	type story struct {
		*programStory
		acme *Company
		g    *Program
	}
	tell := func(t *testing.T) *story {
		s := newProgramStory(t)
		acme := raceAcme(s.w)
		s.alice = raceBob(acme)
		acme.Admin().SetRule(programAttackTakes())
		return &story{programStory: s, acme: acme, g: s.w.Product.NewProgram("Desk Helper", ByItsAddress)}
	}
	lets := func(s *story) *Connected {
		s.w.T.Helper()
		k := s.g.Asks(s.alice, s.messages, programAttackReads, programAttackWrites)
		return k.Yes(InCompany(s.acme), func(r *pb.AnswerProgramRequest) { r.Scopes = []string{programAttackReads} })
	}
	t.Run("the first call without a token", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		answer := programKnocks(s.g, s.alice, s.messages)
		Equal(t, "the status with no token", answer.status, http.StatusUnauthorized)
		assert.NotEmpty(t, answer.header.Get("WWW-Authenticate"), "where to learn how to ask")
		s.g.Asks(s.alice, s.messages, programAttackReads)
	})
	t.Run("the page", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		sees := s.g.Asks(s.alice, s.messages, programAttackReads, programAttackWrites).Sees()
		Equal(t, "the name of the program", sees.GetProgram().GetName(), "Desk Helper")
		assert.NotEmpty(t, sees.GetProgram().GetHost(), "the host that the program proved")
		Equal(t, "the name of the service", sees.GetService().GetName(), "Messages")
		var labels []string
		for _, scope := range sees.GetService().GetScopes() {
			labels = append(labels, scope.GetLabel())
		}
		assert.ElementsMatch(t, []string{"Read what is in Messages", "Change what is in Messages"}, labels)
		assert.NotNil(t, programPlace(sees, ""), "her own space")
		assert.NotNil(t, programPlace(sees, s.acme.ID), "Acme")
		assert.Empty(t, sees.GetAnswerHost(), "a port on her own computer is no host")
		assert.True(t, sees.GetThisComputer(), "where the answer goes")

		web := s.w.Product.NewProgram("Web Helper", ByItsAddress)
		web.Back = web.Server.URL + appBack
		there := web.Asks(s.alice, s.messages, programAttackReads).Sees()
		assert.NotEmpty(t, there.GetAnswerHost(), "a web address has a host")
		assert.False(t, there.GetThisComputer())
	})
	t.Run("fewer scopes", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		c := lets(s)
		Equal(t, "what reading answers", c.Calls(programAttackReads), http.StatusOK)
		told := s.messages.last()
		Equal(t, "who the service is told", told.Subject, s.alice.Person.ID)
		Equal(t, "as what program", told.Client, s.g.ID)
		Equal(t, "for which company", told.Tenant, s.acme.ID)
		Equal(t, "with which role", told.Role, identity.RoleMember)
		Equal(t, "with which scopes", told.Scope, programAttackReads)
		Equal(t, "by which address", told.Email, s.alice.Person.Names[0])
		assert.True(t, told.Proved, "the address is proved")
		assert.NotEmpty(t, told.Name, "by which name")
	})
	t.Run("more asked later", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		c := lets(s)
		answer, err := c.calls(programAttackWrites)
		require.NoError(t, err)
		Equal(t, "the status of a change", answer.status, http.StatusForbidden)
		asks := answer.header.Get("WWW-Authenticate")
		assert.Contains(t, asks, programAttackReads, "all that the call needs")
		assert.Contains(t, asks, programAttackWrites, "all that the call needs")
		both := s.g.Asks(s.alice, s.messages, programAttackReads, programAttackWrites).Yes(InCompany(s.acme))
		Equal(t, "reading with the next yes", both.Calls(programAttackReads), http.StatusOK)
		Equal(t, "changing with the next yes", both.Calls(programAttackWrites), http.StatusOK)
	})
	t.Run("the list", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		lets(s)
		grants := programList(s.alice)
		require.Len(t, grants, 1)
		Equal(t, "the program on the list", grants[0].GetProgram().GetName(), "Desk Helper")
		Equal(t, "the company on the list", grants[0].GetTenant().GetTenantId(), s.acme.ID)
		assert.NotNil(t, grants[0].GetMadeAt(), "when")
		assert.NotEmpty(t, grants[0].GetMadeFrom(), "from where")
		assert.Nil(t, grants[0].GetEndsAt(), "neither the project nor the company has a longest time")
	})
	t.Run("the end", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		c := lets(s)
		Equal(t, "what reading answers", c.Calls(programAttackReads), http.StatusOK)
		programEnds(s.alice, programList(s.alice)[0].GetGrantId())
		programDead(c, "after she ended it")
		assert.Empty(t, programList(s.alice))
	})
	t.Run("events and audit lines", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		lets(s)
		grant := programList(s.alice)[0].GetGrantId()
		programEnds(s.alice, grant)
		s.w.Settle()
		for _, kind := range []string{"program.connected", "program.ended"} {
			heard := s.w.Events.Heard(kind)
			require.Len(t, heard, 1, kind)
			Equal(t, kind+": the grant", heard[0].GrantID, grant)
			Equal(t, kind+": the program", heard[0].ClientID, s.g.ID)
			Equal(t, kind+": the service", heard[0].Resource, s.messages.Server.URL)
		}
		admin := s.acme.Admin()
		for _, kind := range []string{"program_connected", "program_ended"} {
			line := admin.Audited(kind, s.alice.Person, func(*pb.TenantAuditEvent) {})
			Equal(t, kind+": who did it", line.GetActorUserId(), s.alice.Person.ID)
		}
	})
	t.Run("the token holds no address and no session", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		c := lets(s)
		parts := strings.Split(c.Access, ".")
		require.Len(t, parts, 3)
		claims, err := base64.RawURLEncoding.DecodeString(parts[1])
		require.NoError(t, err)
		assert.NotContains(t, string(claims), "@", "no address")
		assert.NotContains(t, string(claims), `"sid"`, "no session")
	})
}

// Five programs make themselves known to the product in five ways, and Alice lets each of them in and sees how it is known.
func TestAProgramMakesItselfKnownInEachWay(t *testing.T) {
	t.Parallel()
	public := func(s *programStory, name string) *Program {
		s.w.T.Helper()
		p := s.w.Product
		app, settings := p.newApp(nil, name, pb.AppKind_APP_KIND_OIDC, []Allowing{func(set *pb.OIDCClientSettings) {
			set.ActsAt = []*pb.ProgramReach{{Resource: s.messages.Server.URL}}
		}})
		made := Do(s.w, p.signedInOwner().CreateProjectOIDCClient, &pb.CreateProjectOIDCClientRequest{
			ProjectId: p.ID, Type: pb.OIDCClientType_OIDC_CLIENT_TYPE_PUBLIC, Settings: settings,
		})
		app.registered(made.GetClient(), "")
		g := p.NewProgram(name, ByRegistration)
		g.Kind = AsAnApp
		g.actsAs(app)
		return g
	}
	kinds := []struct {
		name    string
		program func(*programStory) *Program
		knownBy pb.ProgramKnownBy
	}{
		{"a document at an address", func(s *programStory) *Program {
			return s.w.Product.NewProgram("Desk Helper", ByItsAddress)
		}, pb.ProgramKnownBy_PROGRAM_KNOWN_BY_ADDRESS},
		{"signs with a published key", func(s *programStory) *Program {
			return s.w.Product.NewProgram("Key Helper", ByItsAddressWithKeys)
		}, pb.ProgramKnownBy_PROGRAM_KNOWN_BY_ADDRESS},
		{"registers itself", func(s *programStory) *Program {
			return s.w.Product.NewProgram("New Helper", ByRegistration)
		}, pb.ProgramKnownBy_PROGRAM_KNOWN_BY_REGISTRATION},
		{"an app with a secret", func(s *programStory) *Program {
			return s.w.Product.NewProgram("House Helper", AsAnApp, s.messages)
		}, pb.ProgramKnownBy_PROGRAM_KNOWN_BY_APP},
		{"an app with no secret", func(s *programStory) *Program { return public(s, "Phone Helper") },
			pb.ProgramKnownBy_PROGRAM_KNOWN_BY_APP},
	}
	for _, kind := range kinds {
		t.Run(kind.name+" reads, renews and leaves", func(t *testing.T) {
			t.Parallel()
			s := newProgramStory(t)
			k := kind.program(s).Asks(s.alice, s.messages, programAttackReads)
			sees := k.Sees()
			Equal(t, "how the page says it is known", sees.GetProgram().GetKnownBy(), kind.knownBy)
			assert.False(t, sees.GetProgram().GetVouched())
			c := k.Yes()
			Equal(t, "what reading answers", c.Calls(programAttackReads), http.StatusOK)
			require.Empty(t, c.Renews())
			c.Leaves()
			assert.NotEmpty(t, c.Renews(), "a renewal after it left")
		})
	}
	t.Run("vouched", func(t *testing.T) {
		t.Parallel()
		s := newProgramStory(t)
		g := s.w.Product.NewProgram("Desk Helper", ByItsAddress)
		g.Asks(s.alice, s.messages, programAttackReads).Yes()
		programAttackSays(s.w.Product, g.ID, pb.ProgramWord_PROGRAM_WORD_VOUCHED, "Desk by Harbour", "Checked")
		sees := g.Asks(s.alice, s.messages, programAttackReads).Sees()
		assert.True(t, sees.GetProgram().GetVouched())
		Equal(t, "the name the staff gave", sees.GetProgram().GetName(), "Desk by Harbour")
	})
	ways := map[string]struct {
		kind ProgramKind
		rest []string
	}{
		"address turned off":           {ByItsAddress, []string{"registration", "app"}},
		"registration turned off":      {ByRegistration, []string{"address", "app"}},
		"the way of an app turned off": {AsAnApp, []string{"address", "registration"}},
	}
	for name, way := range ways {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newProgramStory(t)
			g := s.w.Product.NewProgram("Desk Helper", way.kind, s.messages)
			c := g.Asks(s.alice, s.messages, programAttackReads).Yes()
			s.w.Product.SetSetting("ways.programs.known_by", way.rest)
			s.w.Pass(programAttackMinute)
			assert.NotEmpty(t, c.Renews(), "one that was in goes no further")
			back, page := g.AsksAndIsTold(s.alice, s.messages, nil)
			assert.True(t, page.status >= http.StatusBadRequest || back.Get("error") != "", "it is not let in")
		})
	}
	t.Run("a document that changed its name", func(t *testing.T) {
		t.Parallel()
		s := newProgramStory(t)
		g := s.w.Product.NewProgram("Desk Helper", ByItsAddress)
		g.Asks(s.alice, s.messages, programAttackReads).Yes()
		g.Name = "Table Helper"
		s.w.Pass(2 * Day)
		s.alice.Renew()
		sees := g.Asks(s.alice, s.messages, programAttackReads).Sees()
		Equal(t, "the name on the page", sees.GetProgram().GetName(), "Table Helper")
	})
	t.Run("keys that were replaced", func(t *testing.T) {
		t.Parallel()
		s := newProgramStory(t)
		g := s.w.Product.NewProgram("Key Helper", ByItsAddressWithKeys)
		c := g.Asks(s.alice, s.messages, programAttackReads).Yes()
		g.key = s.w.newProgramKey()
		s.w.Pass(2 * Day)
		assert.Empty(t, c.Renews(), "signed with the new key")
	})
	t.Run("another port on this computer", func(t *testing.T) {
		t.Parallel()
		s := newProgramStory(t)
		g := s.w.Product.NewProgram("Desk Helper", ByItsAddress)
		other := s.w.programBack()
		require.NoError(t, g.meetsBeside(s.alice, s.messages))
		k, address := g.wants(s.alice, s.messages, []string{programAttackReads}, func(v url.Values) { v.Set("redirect_uri", other) })
		_, back, err := k.opens(address)
		require.NoError(t, err)
		if back != "" {
			t.Fatalf("nobody was asked: %s", programTold(back))
		}
		Equal(t, "where the answer goes", k.Sees().GetThisComputer(), true)
	})
}

// A program that shows a code on a screen is let in by Alice on another device, or told why not.
func TestAProgramShowsACode(t *testing.T) {
	t.Parallel()
	tell := func(t *testing.T) (*programStory, *Program) {
		s := newProgramStory(t, Set("ways.programs.codes", true))
		return s, s.w.Product.NewProgram("Screen Helper", ByItsAddress).ShowsCodes()
	}
	t.Run("yes", func(t *testing.T) {
		t.Parallel()
		s, g := tell(t)
		k := g.AsksWithACode(s.alice, s.messages, programAttackReads)
		sees := k.Sees()
		assert.True(t, sees.GetByCode())
		assert.NotEmpty(t, sees.GetAskedFrom(), "where the code was asked from")
		c := k.Yes()
		Equal(t, "what reading answers", c.Calls(programAttackReads), http.StatusOK)
		s.w.Clock.Pass(k.every)
		_, refused := k.polls(t.Context())
		require.NotNil(t, refused, "one more poll after the tokens")
		Equal(t, "the word after the tokens", refused.Word, "invalid_grant")
	})
	t.Run("no", func(t *testing.T) {
		t.Parallel()
		s, g := tell(t)
		Equal(t, "what a no is told as", g.AsksWithACode(s.alice, s.messages, programAttackReads).No(), "access_denied")
	})
	t.Run("ran out", func(t *testing.T) {
		t.Parallel()
		s, g := tell(t)
		k := g.AsksWithACode(s.alice, s.messages, programAttackReads)
		s.w.Pass(k.lasts + programAttackMinute)
		_, refused := k.polls(t.Context())
		require.NotNil(t, refused)
		Equal(t, "the word for a code that ran out", refused.Word, "expired_token")
	})
	t.Run("too soon", func(t *testing.T) {
		t.Parallel()
		s, g := tell(t)
		k := g.AsksWithACode(s.alice, s.messages, programAttackReads)
		var words []string
		for range 2 {
			_, refused := k.polls(t.Context())
			require.NotNil(t, refused)
			words = append(words, refused.Word)
		}
		Equal(t, "the answer to wait, and the answer to a poll at once", words, []string{"authorization_pending", "slow_down"})
	})
	t.Run("codes off for the product", func(t *testing.T) {
		t.Parallel()
		s, g := tell(t)
		s.w.Product.SetSetting("ways.programs.codes", false)
		s.w.Pass(programAttackMinute)
		said := programAttackPosts(s.w.Product, s.w.newNetwork(), programAttackCodesAt, url.Values{
			"client_id": {g.ID}, "resource": {s.messages.Server.URL}, "scope": {programAttackReads},
		})
		assert.GreaterOrEqual(t, said.status, http.StatusBadRequest)
		assert.NotContains(t, said.body, "user_code")
	})
	t.Run("codes off in the company", func(t *testing.T) {
		t.Parallel()
		s, g := tell(t)
		acme := raceAcme(s.w)
		bob := raceBob(acme)
		acme.Admin().SetRule(programAttackTakes(func(r *pb.ProgramRule) { r.CodesAllowed = false }))
		sees := g.AsksWithACode(bob, s.messages, programAttackReads).Sees()
		assert.NotEqual(t, pb.ProgramPlaceState_PROGRAM_PLACE_STATE_OPEN, programAttackState(sees, acme.ID))
		assert.Equal(t, pb.ProgramPlaceState_PROGRAM_PLACE_STATE_OPEN, programAttackState(sees, ""))
	})
	t.Run("typed in small letters and with a space", func(t *testing.T) {
		t.Parallel()
		s, g := tell(t)
		k := g.AsksWithACode(s.alice, s.messages, programAttackReads)
		plain := strings.ToLower(strings.ReplaceAll(k.Code, "-", ""))
		typed := plain[:len(plain)/2] + " " + plain[len(plain)/2:]
		programNames(s.alice)
		sees := Do(s.w, s.alice.GetAskingProgram, &pb.GetAskingProgramRequest{Asked: &pb.GetAskingProgramRequest_Code{Code: typed}})
		Equal(t, "the program that the typed code names", sees.GetProgram().GetName(), "Screen Helper")
	})
}

// Alice makes a token by hand for a script, and it lives no longer than she said.
func TestATokenIsMadeByHand(t *testing.T) {
	t.Parallel()
	tell := func(t *testing.T, more ...Option) *programStory {
		s := newProgramStory(t, append([]Option{Set("ways.programs.tokens_by_hand", true)}, more...)...)
		s.alice.MakePasskey("Alice's phone")
		return s
	}
	asks := func(s *programStory) *pb.CreateProgramTokenRequest {
		req := programAttackTokenByHand(s.messages, "Night script")
		req.EndsAt = timestamppb.New(s.w.Clock.Now().Add(30 * Day))
		return req
	}
	makes := func(s *programStory) (*pb.ProgramGrant, string) {
		s.w.T.Helper()
		programNames(s.alice)
		return programAttackMakes(s.alice, asks(s))
	}
	t.Run("made and used", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		_, token := makes(s)
		programAttackIsAlive(s.messages, "a token made by hand", token)
		script := s.w.Product.NewProgram("Night script", ByRegistration)
		c := &Connected{Program: script, Service: s.messages, Device: s.alice, Access: token}
		Equal(t, "what reading answers", c.Calls(programAttackReads), http.StatusOK)
		assert.True(t, s.messages.last().ByHand)
		said := programAttackPosts(s.w.Product, s.w.newNetwork(), programAttackTokensAt, url.Values{
			"grant_type": {"refresh_token"}, "refresh_token": {token}, "resource": {s.messages.Server.URL},
		})
		assert.GreaterOrEqual(t, said.status, http.StatusBadRequest, "it renews nothing")
	})
	t.Run("sent again under the same request id", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		programNames(s.alice)
		s.alice.Recently()
		req := asks(s)
		first := Do(s.w, s.alice.CreateProgramToken, req)
		again := Do(s.w, s.alice.CreateProgramToken, req)
		Equal(t, "the grant of the second answer", again.GetGrant().GetGrantId(), first.GetGrant().GetGrantId())
		assert.Empty(t, again.GetToken(), "a token is shown once")
		assert.Len(t, programList(s.alice), 1)
	})
	t.Run("on the list", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		made, _ := makes(s)
		grants := programList(s.alice)
		require.Len(t, grants, 1)
		Equal(t, "the grant on the list", grants[0].GetGrantId(), made.GetGrantId())
		Equal(t, "its name", grants[0].GetProgram().GetName(), "Night script")
		Equal(t, "how it is known", grants[0].GetProgram().GetKnownBy(), pb.ProgramKnownBy_PROGRAM_KNOWN_BY_PERSON)
	})
	t.Run("its day", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		_, token := makes(s)
		s.w.Pass(29 * Day)
		programAttackIsAlive(s.messages, "the day before", token)
		s.w.Pass(2 * Day)
		programAttackIsDead(s.messages, "after its day", token)
	})
	t.Run("ended", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		made, token := makes(s)
		programAttackIsAlive(s.messages, "before she ends it", token)
		programEnds(s.alice, made.GetGrantId())
		programAttackIsDead(s.messages, "after she ended it", token)
	})
	refused := func(name string, code connect.Code, reason refusal.Reason, before func(*programStory) *pb.CreateProgramTokenRequest) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := tell(t)
			programNames(s.alice)
			s.alice.Recently()
			req := before(s)
			Refused(s.w, s.alice.CreateProgramToken, req, code, reason)
		})
	}
	refused("without a fresh proof", connect.CodeFailedPrecondition, refusal.ProgramNeedsProof,
		func(s *programStory) *pb.CreateProgramTokenRequest {
			s.w.Pass(programAttackMinute * 30)
			s.alice.Renew()
			return asks(s)
		})
	refused("an end that has passed", connect.CodeInvalidArgument, refusal.ProgramEndInvalid,
		func(s *programStory) *pb.CreateProgramTokenRequest {
			req := asks(s)
			req.EndsAt = timestamppb.New(s.w.Clock.Now().Add(-time.Hour))
			return req
		})
	t.Run("later than the product allows is as late as it allows", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		programNames(s.alice)
		s.alice.Recently()
		req := asks(s)
		req.EndsAt = timestamppb.New(s.w.Clock.Now().Add(400 * Day))
		made := Do(s.w, s.alice.CreateProgramToken, req)
		ends := made.GetGrant().GetEndsAt()
		require.NotNil(t, ends)
		assert.False(t, ends.AsTime().After(s.w.Clock.Now().Add(366*Day)), "a year at most")
		assert.True(t, ends.AsTime().After(s.w.Clock.Now().Add(364*Day)), "and not sooner")
	})
	refused("tokens by hand off", connect.CodeFailedPrecondition, refusal.ProgramTokenOff,
		func(s *programStory) *pb.CreateProgramTokenRequest {
			s.w.Product.SetSetting("ways.programs.tokens_by_hand", false)
			s.w.Pass(programAttackMinute)
			return asks(s)
		})
	t.Run("the company wants none", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		acme := raceAcme(s.w)
		bob := raceBob(acme)
		acme.Admin().SetRule(programAttackTakes(func(r *pb.ProgramRule) { r.TokensByHandAllowed = false }))
		programNames(bob)
		bob.Recently()
		req := asks(s)
		req.TenantId = acme.ID
		Refused(s.w, bob.CreateProgramToken, req, connect.CodePermissionDenied, refusal.ProgramNotLet)
	})
}

// Acme says which programs it takes: Alice sees it closed, asks, Bob the admin answers, and may refuse again.
func TestACompanySaysWhichProgramsItTakes(t *testing.T) {
	t.Parallel()
	const anyOf, listed = pb.ProgramsAllowed_PROGRAMS_ALLOWED_ANY, pb.ProgramsAllowed_PROGRAMS_ALLOWED_LISTED
	type story struct {
		*programStory
		acme *Company
		g    *Program
	}
	tell := func(t *testing.T, changes ...func(*pb.ProgramRule)) *story {
		s := newProgramStory(t, Set("ways.programs.codes", true), Set("ways.programs.tokens_by_hand", true))
		acme := raceAcme(s.w)
		s.alice = raceBob(acme)
		acme.Admin().SetRule(programAttackTakes(changes...))
		return &story{programStory: s, acme: acme, g: s.w.Product.NewProgram("Desk Helper", ByItsAddress)}
	}
	asks := func(s *story, scopes ...string) *ProgramAsk {
		s.w.T.Helper()
		return s.g.Asks(s.alice, s.messages, scopes...)
	}
	state := func(s *story, scopes ...string) pb.ProgramPlaceState {
		s.w.T.Helper()
		return programAttackState(asks(s, scopes...).Sees(), s.acme.ID)
	}
	says := func(s *story, word pb.ProgramWord, reach []*pb.ProgramReach) {
		s.w.T.Helper()
		admin := s.acme.Admin()
		admin.Device.Recently()
		var revision int64
		for _, p := range Do(s.w, admin.ListTenantPrograms, &pb.ListTenantProgramsRequest{TenantId: s.acme.ID}).GetPrograms() {
			if p.GetProgram().GetClientId() == s.g.ID {
				revision = p.GetRevision()
			}
		}
		Do(s.w, admin.SetTenantProgram, &pb.SetTenantProgramRequest{
			TenantId: s.acme.ID, ClientId: s.g.ID, Word: word, Reach: reach, ExpectedRevision: revision,
		})
	}
	ofListed := func(r *pb.ProgramRule) { r.Allowed = listed }
	asksAdmin := func(s *story) {
		s.w.T.Helper()
		k := asks(s, programAttackReads)
		sees := k.Sees()
		Equal(s.w.T, "what Acme is on the page", programAttackState(sees, s.acme.ID), pb.ProgramPlaceState_PROGRAM_PLACE_STATE_ASK_ADMIN)
		Do(s.w, s.alice.AskTenantForProgram, &pb.AskTenantForProgramRequest{
			RequestId: sees.GetRequestId(), TenantId: s.acme.ID, Note: "For my reports",
		})
	}
	t.Run("closed", func(t *testing.T) {
		t.Parallel()
		s := tell(t, ofListed)
		Equal(t, "Acme on the page", state(s, programAttackReads), pb.ProgramPlaceState_PROGRAM_PLACE_STATE_ASK_ADMIN)
		c := asks(s, programAttackReads).Yes()
		Equal(t, "her own space goes on", c.Calls(programAttackReads), http.StatusOK)
	})
	t.Run("asked", func(t *testing.T) {
		t.Parallel()
		s := tell(t, ofListed)
		asksAdmin(s)
		Equal(t, "Acme after she asked", state(s, programAttackReads), pb.ProgramPlaceState_PROGRAM_PLACE_STATE_ASKED)
		admin := s.acme.Admin()
		waiting := Do(s.w, admin.ListTenantPrograms, &pb.ListTenantProgramsRequest{TenantId: s.acme.ID, Waiting: true}).GetPrograms()
		require.Len(t, waiting, 1)
		require.Len(t, waiting[0].GetWishes(), 1)
		Equal(t, "who asked", waiting[0].GetWishes()[0].GetUserId(), s.alice.Person.ID)
		Equal(t, "why", waiting[0].GetWishes()[0].GetNote(), "For my reports")
	})
	t.Run("allowed", func(t *testing.T) {
		t.Parallel()
		s := tell(t, ofListed)
		asksAdmin(s)
		says(s, pb.ProgramWord_PROGRAM_WORD_ALLOWED,
			[]*pb.ProgramReach{{Resource: s.messages.Server.URL, Scopes: []string{programAttackReads}}})
		c := asks(s, programAttackReads, programAttackWrites).Yes(InCompany(s.acme))
		Equal(t, "what she was let in with", c.Scopes, []string{programAttackReads})
	})
	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		atAcme := asks(s, programAttackReads).Yes(InCompany(s.acme))
		own := s.w.Product.NewProgram("Home Helper", ByItsAddress).Asks(s.alice, s.messages, programAttackReads).Yes()
		says(s, pb.ProgramWord_PROGRAM_WORD_REFUSED, nil)
		programDead(atAcme, "after Acme refused")
		Equal(t, "the program in her own space", own.Calls(programAttackReads), http.StatusOK)
		Equal(t, "Acme on the page", state(s, programAttackReads), pb.ProgramPlaceState_PROGRAM_PLACE_STATE_REFUSED)
		sees := asks(s, programAttackReads).Sees()
		Refused(s.w, s.alice.AskTenantForProgram, &pb.AskTenantForProgramRequest{RequestId: sees.GetRequestId(), TenantId: s.acme.ID},
			connect.CodeFailedPrecondition, refusal.ProgramAskNotNeeded)
	})
	values := map[string]struct {
		allowed pb.ProgramsAllowed
		is      pb.ProgramPlaceState
	}{
		"any":    {anyOf, pb.ProgramPlaceState_PROGRAM_PLACE_STATE_OPEN},
		"known":  {pb.ProgramsAllowed_PROGRAMS_ALLOWED_KNOWN, pb.ProgramPlaceState_PROGRAM_PLACE_STATE_OPEN},
		"listed": {listed, pb.ProgramPlaceState_PROGRAM_PLACE_STATE_ASK_ADMIN},
		"nobody": {pb.ProgramsAllowed_PROGRAMS_ALLOWED_NOBODY, pb.ProgramPlaceState_PROGRAM_PLACE_STATE_REFUSED},
	}
	for name, value := range values {
		t.Run("the value "+name, func(t *testing.T) {
			t.Parallel()
			s := tell(t, func(r *pb.ProgramRule) { r.Allowed = value.allowed })
			Equal(t, "Acme on the page", state(s, programAttackReads), value.is)
			if value.allowed == pb.ProgramsAllowed_PROGRAMS_ALLOWED_KNOWN {
				newcomer := s.w.Product.NewProgram("New Helper", ByRegistration)
				sees := newcomer.Asks(s.alice, s.messages, programAttackReads).Sees()
				Equal(t, "one that registered itself", programAttackState(sees, s.acme.ID),
					pb.ProgramPlaceState_PROGRAM_PLACE_STATE_REFUSED)
			}
		})
	}
	t.Run("only reading", func(t *testing.T) {
		t.Parallel()
		s := tell(t, func(r *pb.ProgramRule) { r.ChangesAllowed = false })
		c := asks(s, programAttackReads, programAttackWrites).Yes(InCompany(s.acme))
		Equal(t, "what she was let in with", c.Scopes, []string{programAttackReads})
	})
	t.Run("a guest", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		s.acme.Admin().SetRule(func(r *pb.TenantRule) { r.GuestsAllowed = true })
		gina := s.w.Person("gina@example.org").SignUp()
		s.w.Pass(codeEvery) // A second code to one address waits.
		gina.Accept(s.acme.Admin().Invite("gina@example.org", func(r *pb.CreateTenantInvitationRequest) { r.Role = identity.RoleGuest }),
			gina.Person.Code("gina@example.org"))
		closed := s.g.Asks(gina, s.messages, programAttackReads).Sees()
		assert.NotEqual(t, pb.ProgramPlaceState_PROGRAM_PLACE_STATE_OPEN, programAttackState(closed, s.acme.ID), "no guests")
		s.acme.Admin().SetRule(programAttackTakes(func(r *pb.ProgramRule) { r.GuestsAllowed = true }))
		open := s.g.Asks(gina, s.messages, programAttackReads).Sees()
		assert.NotEqual(t, programAttackState(closed, s.acme.ID), programAttackState(open, s.acme.ID), "guests taken")
	})
	t.Run("somebody not in the group, then in it", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		admin := s.acme.Admin()
		group := programAttackGroup(admin, "Reporters")
		admin.SetRule(programAttackTakes(func(r *pb.ProgramRule) { r.GroupIds = []string{group} }))
		assert.NotEqual(t, pb.ProgramPlaceState_PROGRAM_PLACE_STATE_OPEN, state(s, programAttackReads), "not in the group")
		programAttackJoins(admin, group, s.alice)
		Equal(t, "in the group", state(s, programAttackReads), pb.ProgramPlaceState_PROGRAM_PLACE_STATE_OPEN)
	})
	t.Run("more than the longest time", func(t *testing.T) {
		t.Parallel()
		s := tell(t, func(r *pb.ProgramRule) { r.LongestSeconds = 3600 })
		asks(s, programAttackReads).Yes(InCompany(s.acme))
		grants := programList(s.alice)
		require.Len(t, grants, 1)
		lasts := grants[0].GetEndsAt().AsTime().Sub(grants[0].GetMadeAt().AsTime())
		assert.LessOrEqual(t, lasts, time.Hour)
	})
	t.Run("from a network that the rule does not name", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		c := asks(s, programAttackReads).Yes(InCompany(s.acme))
		admin := s.acme.Admin()
		admin.SetRule(Members(From(s.alice.Network+"/32", admin.Device.Network+"/32")))
		s.g.Network = s.w.newNetwork()
		assert.NotEmpty(t, c.Renews(), "a renewal from elsewhere")
	})
	t.Run("somebody who must prove more for Acme", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		s.acme.Admin().SetRule(Members(AskedAgainAfter(time.Hour)))
		s.w.Pass(2 * time.Hour)
		s.alice.Renew()
		sees := asks(s, programAttackReads).Sees()
		Equal(t, "Acme on the page", programAttackState(sees, s.acme.ID), pb.ProgramPlaceState_PROGRAM_PLACE_STATE_MORE_PROOF)
		assert.NotEmpty(t, programPlace(sees, s.acme.ID).GetSteps(), "the steps")
		passkey, has := newestKey[*Passkey](s.alice.Person)
		require.True(t, has)
		s.alice.Prove(passkey)
		asks(s, programAttackReads).Yes(InCompany(s.acme))
	})
}

// Alice lets a program act as a non-human identity of hers at Acme, and it works no longer than that identity may.
func TestAProgramActsAsANonHuman(t *testing.T) {
	t.Parallel()
	type story struct {
		*programStory
		acme  *Company
		admin *Visit
		bot   *NonHuman
		g     *Program
		works *Connected
	}
	tell := func(t *testing.T) *story {
		s := newProgramStory(t)
		acme := raceAcme(s.w)
		s.alice = raceBob(acme)
		admin := acme.Admin()
		admin.SetRule(programAttackTakes(func(r *pb.ProgramRule) { r.NonHumanAllowed = true }), func(r *pb.TenantRule) {
			r.NonHuman = &pb.NonHumanRule{MayAdd: pb.NonHumanAdd_NON_HUMAN_ADD_MEMBERS}
		})
		s.messages.Changed(func(set *pb.ResourceServerSettings) { set.NonHuman = true })
		bot := s.alice.Enter(acme).AddNonHuman("Night worker")
		return &story{programStory: s, acme: acme, admin: admin, bot: bot, g: s.w.Product.NewProgram("Desk Helper", ByItsAddress)}
	}
	lets := func(s *story) *Connected {
		s.w.T.Helper()
		return s.g.Asks(s.alice, s.messages, programAttackReads).Yes(InCompany(s.acme), AsNonHuman(s.bot))
	}
	t.Run("let in", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		c := lets(s)
		Equal(t, "what reading answers", c.Calls(programAttackReads), http.StatusOK)
		told := s.messages.last()
		Equal(t, "who the service is told", told.Subject, s.bot.ID)
		Equal(t, "its owner", told.Owner, s.alice.Person.ID)
		Equal(t, "the company", told.Tenant, s.acme.ID)
		Equal(t, "its role there", told.Role, identity.RoleMember)
		assert.NotContains(t, told.Act, s.alice.Person.ID, "no person is at work")
		assert.Empty(t, told.Email+told.Name, "and none is named")
		assert.False(t, told.Proved)
	})
	t.Run("the networks of the identity", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		c := lets(s)
		s.alice.Recently()
		Do(s.w, s.alice.SetNonHumanIdentityAllowedNetworks, &pb.SetNonHumanIdentityAllowedNetworksRequest{
			NonHumanIdentityId: s.bot.ID, AllowedNetworks: []string{"203.0.113.0/24"},
		})
		assert.NotEmpty(t, c.Renews(), "a renewal from a network the identity does not name")
	})
	t.Run("the networks of the rule of Acme", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		c := lets(s)
		s.admin.SetRule(func(r *pb.TenantRule) { r.NonHuman.Networks = []string{"203.0.113.0/24"} })
		assert.NotEmpty(t, c.Renews(), "a renewal from a network the rule does not name")
	})
	over := map[string]func(*story){
		"stopped": func(s *story) {
			s.alice.Recently()
			Do(s.w, s.alice.DeactivateNonHumanIdentity, &pb.DeactivateNonHumanIdentityRequest{
				NonHumanIdentityId: s.bot.ID, Reason: "Not needed",
			})
		},
		"given to somebody else": func(s *story) {
			bob := attackMember(s.acme, "bob2@acme.example", identity.RoleMember)
			s.alice.Recently()
			Do(s.w, s.alice.TransferNonHumanIdentity, &pb.TransferNonHumanIdentityRequest{
				NonHumanIdentityId: s.bot.ID, NewOwnerUserId: bob.Person.ID,
			})
			s.w.Pass(11 * time.Second)
			Equal(s.w.T, "it is hers until Bob accepts", s.works.Calls(programAttackReads), http.StatusOK)
			bob.Recently()
			Do(s.w, bob.AcceptNonHumanIdentityTransfer, &pb.AcceptNonHumanIdentityTransferRequest{NonHumanIdentityId: s.bot.ID})
		},
		"its place ended": func(s *story) {
			s.admin.Device.Recently()
			Do(s.w, s.admin.RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: s.acme.ID, UserId: s.bot.ID})
		},
	}
	for name, end := range over {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := tell(t)
			c := lets(s)
			s.works = c
			Equal(t, "what reading answers", c.Calls(programAttackReads), http.StatusOK)
			end(s)
			programDead(c, name)
		})
	}
	t.Run("its owner is away too long", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		c := lets(s)
		s.admin.SetRule(func(r *pb.TenantRule) { r.NonHuman.OwnerWithinSeconds = int64(Day / time.Second) })
		s.w.Pass(3 * Day)
		assert.NotEmpty(t, c.Renews(), "a renewal with an owner who was not seen")
	})
	t.Run("an identity that is not hers", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		bob := attackMember(s.acme, "bob2@acme.example", identity.RoleMember)
		sees := s.g.Asks(bob, s.messages, programAttackReads).Sees()
		Refused(s.w, bob.AnswerProgram, &pb.AnswerProgramRequest{
			RequestId: sees.GetRequestId(), ExpectedRevision: sees.GetRevision(), Yes: true, TenantId: s.acme.ID,
			ActsAsUserId: s.bot.ID, Scopes: []string{programAttackReads},
		}, connect.CodeNotFound, refusal.ProgramActorUnknown)
	})
	t.Run("not at this service", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		s.messages.Changed(func(set *pb.ResourceServerSettings) { set.NonHuman = false })
		s.w.Pass(programAttackMinute)
		s.alice.Renew()
		sees := s.g.Asks(s.alice, s.messages, programAttackReads).Sees()
		assert.Empty(t, programPlace(sees, s.acme.ID).GetActors(), "no identity is offered")
	})
}

// The staff of the product vouch for a program, refuse one and end what a person let in, and have the last word.
func TestTheStaffHaveTheLastWordOnAProgram(t *testing.T) {
	t.Parallel()
	type story struct {
		*programStory
		g     *Program
		works *Connected
		staff *Device
	}
	tell := func(t *testing.T) *story {
		s := newProgramStory(t)
		g := s.w.Product.NewProgram("Desk Helper", ByItsAddress)
		works := g.Asks(s.alice, s.messages, programAttackReads).Yes()
		return &story{programStory: s, g: g, works: works, staff: programAttackStaff(s.w.Product)}
	}
	listed := func(s *story) *pb.ProjectProgram {
		s.w.T.Helper()
		s.staff.Recently()
		for _, p := range Do(s.w, s.staff.ListProjectPrograms, &pb.ListProjectProgramsRequest{ProjectId: s.w.Product.ID}).GetPrograms() {
			if p.GetProgram().GetClientId() == s.g.ID {
				return p
			}
		}
		s.w.T.Fatalf("the list of the staff does not have %s", s.g.Name)
		return nil
	}
	word := func(s *story, word pb.ProgramWord, name, why string) *pb.SetProjectProgramRequest {
		revision := listed(s).GetRevision()
		return &pb.SetProjectProgramRequest{
			ProjectId: s.w.Product.ID, ClientId: s.g.ID, Word: word, Name: name, Reason: why, ExpectedRevision: revision,
		}
	}
	says := func(s *story, w pb.ProgramWord, name, why string) {
		s.w.T.Helper()
		req := word(s, w, name, why)
		Do(s.w, s.staff.SetProjectProgram, req)
	}
	t.Run("vouched", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		Equal(t, "how many people use it", listed(s).GetPeople(), int32(1))
		says(s, pb.ProgramWord_PROGRAM_WORD_VOUCHED, "Desk by Harbour", "Checked")
		sees := s.g.Asks(s.alice, s.messages, programAttackReads).Sees()
		assert.True(t, sees.GetProgram().GetVouched())
		Equal(t, "the name on the page", sees.GetProgram().GetName(), "Desk by Harbour")
		Equal(t, "what it calls itself", listed(s).GetCallsItself(), "Desk Helper")
	})
	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		says(s, pb.ProgramWord_PROGRAM_WORD_REFUSED, "", "It copies mail")
		programDead(s.works, "after the staff refused it")
		back, page := s.g.AsksAndIsTold(s.alice, s.messages, nil)
		assert.True(t, page.status >= http.StatusBadRequest || back.Get("error") != "", "it cannot be let in again")
	})
	t.Run("taken back", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		says(s, pb.ProgramWord_PROGRAM_WORD_REFUSED, "", "It copies mail")
		s.w.Pass(programAttackMinute)
		says(s, pb.ProgramWord_PROGRAM_WORD_UNSPECIFIED, "", "It no longer does")
		s.alice.Renew()
		programDead(s.works, "what was ended stays ended")
		again := s.g.Asks(s.alice, s.messages, programAttackReads).Yes()
		Equal(t, "what reading answers when let in again", again.Calls(programAttackReads), http.StatusOK)
	})
	t.Run("a company cannot allow what they refused", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		acme := raceAcme(s.w)
		admin := acme.Admin()
		says(s, pb.ProgramWord_PROGRAM_WORD_REFUSED, "", "It copies mail")
		admin.Device.Recently()
		shown := Do(s.w, admin.SetTenantProgram, &pb.SetTenantProgramRequest{
			TenantId: acme.ID, ClientId: s.g.ID, Word: pb.ProgramWord_PROGRAM_WORD_ALLOWED,
		}).GetProgram()
		Equal(t, "the word the company is shown", shown.GetWord(), pb.ProgramWord_PROGRAM_WORD_REFUSED)
		assert.Empty(t, shown.GetSetBy(), "no name of the company's stands with it")
		assert.Empty(t, shown.GetNote())
		back, page := s.g.AsksAndIsTold(s.alice, s.messages, nil)
		assert.Empty(t, back.Get("code"))
		assert.True(t, page.status >= http.StatusBadRequest || back.Get("error") != "", "the page still says it is refused")
		programDead(s.works, "after the company tried to allow it")
	})
	ends := map[string]func(*story) *pb.EndProjectProgramsRequest{
		"ended for a person": func(s *story) *pb.EndProjectProgramsRequest {
			return &pb.EndProjectProgramsRequest{Which: &pb.EndProjectProgramsRequest_UserId{UserId: s.alice.Person.ID}}
		},
		"ended for one grant": func(s *story) *pb.EndProjectProgramsRequest {
			return &pb.EndProjectProgramsRequest{Which: &pb.EndProjectProgramsRequest_GrantId{GrantId: programList(s.alice)[0].GetGrantId()}}
		},
	}
	for name, which := range ends {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := tell(t)
			req := which(s)
			req.ProjectId, req.Reason = s.w.Product.ID, "The computer was lost"
			s.staff.Recently()
			Equal(t, "how many ended", Do(s.w, s.staff.EndProjectPrograms, req).GetEnded(), int32(1))
			programDead(s.works, name)
			again := s.g.Asks(s.alice, s.messages, programAttackReads).Yes()
			Equal(t, "nothing is refused", again.Calls(programAttackReads), http.StatusOK)
		})
	}
	t.Run("without a reason", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		req := word(s, pb.ProgramWord_PROGRAM_WORD_REFUSED, "", "")
		Refused(s.w, s.staff.SetProjectProgram, req, connect.CodeInvalidArgument, refusal.ProgramReasonMissing)
		Equal(t, "what reading answers", s.works.Calls(programAttackReads), http.StatusOK)
	})
	t.Run("a word changed by somebody else meanwhile", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		late := word(s, pb.ProgramWord_PROGRAM_WORD_REFUSED, "", "It copies mail")
		says(s, pb.ProgramWord_PROGRAM_WORD_VOUCHED, "Desk by Harbour", "Checked")
		Refused(s.w, s.staff.SetProjectProgram, late, connect.CodeAborted, refusal.ProgramWordStale)
	})
}

// The owner of a service says what programs may do there, changes it, and takes the service away.
func TestAServiceSaysWhatProgramsMayDo(t *testing.T) {
	t.Parallel()
	type story struct {
		*programStory
		g     *Program
		works *Connected
	}
	tell := func(t *testing.T) *story {
		s := newProgramStory(t)
		g := s.w.Product.NewProgram("Desk Helper", ByItsAddress)
		works := g.Asks(s.alice, s.messages, programAttackReads, programAttackWrites).Yes()
		return &story{programStory: s, g: g, works: works}
	}
	only := func(set *pb.ResourceServerSettings, scopes ...string) {
		set.Scopes = slices.DeleteFunc(set.Scopes, func(s *pb.ResourceServerScope) bool { return !slices.Contains(scopes, s.GetScope()) })
	}
	t.Run("no scopes", func(t *testing.T) {
		t.Parallel()
		s := newProgramStory(t)
		quiet := s.w.Product.addProgramService("Quiet", &pb.ResourceServerSettings{Name: "Quiet"})
		g := s.w.Product.NewProgram("Desk Helper", ByItsAddress)
		back, page := g.AsksAndIsTold(s.alice, quiet, nil)
		assert.True(t, page.status >= http.StatusBadRequest || back.Get("error") != "", "no program can ask")
	})
	t.Run("two languages", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		programNames(s.alice)
		s.alice.Language = "de" // The page's requests say which language it is read in.
		sees := s.g.Asks(s.alice, s.messages, programAttackReads).Sees()
		require.NotEmpty(t, sees.GetService().GetScopes())
		Equal(t, "the label", sees.GetService().GetScopes()[0].GetLabel(), "Lesen, was in Messages steht")
	})
	t.Run("a scope less", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		s.messages.Changed(func(set *pb.ResourceServerSettings) { only(set, programAttackReads) })
		s.w.Pass(11 * time.Second)
		Equal(t, "reading", s.works.Calls(programAttackReads), http.StatusOK)
		Equal(t, "changing", s.works.Calls(programAttackWrites), http.StatusForbidden)
		s.messages.Changed(func(set *pb.ResourceServerSettings) {
			set.Scopes = []*pb.ResourceServerScope{ProgramScope("messages:count", "Count messages", "Zählen", false, true)}
		})
		programDead(s.works, "with nothing left")
	})
	t.Run("a scope more", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		s.messages.Changed(func(set *pb.ResourceServerSettings) {
			set.Scopes = append(set.Scopes, ProgramScope("messages:send", "Send messages", "Senden", true, false))
		})
		require.Empty(t, s.works.Renews())
		assert.NotContains(t, s.works.Scopes, "messages:send", "given to nobody who did not say yes")
	})
	t.Run("a new secret", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		old, id := s.messages.Secret, s.messages.Row.GetResourceServerId()
		owner := programAttackStaff(s.w.Product)
		rotated := Do(s.w, owner.RotateProjectResourceServerSecret, &pb.RotateProjectResourceServerSecretRequest{
			ProjectId: s.w.Product.ID, ResourceServerId: id,
		})
		s.messages.keeps(rotated.GetResourceServer(), rotated.GetSecret())
		s.w.Pass(11 * time.Second)
		said := programAttackAsksAs(s.w.Product, id, old, s.works.Access, s.w.newNetwork())
		Equal(t, "the old secret", said.status, http.StatusUnauthorized)
		Equal(t, "the program notices nothing", s.works.Calls(programAttackReads), http.StatusOK)
		assert.Empty(t, s.works.Renews())
	})
	t.Run("removed", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		owner := programAttackStaff(s.w.Product)
		Do(s.w, owner.DeleteProjectResourceServer, &pb.DeleteProjectResourceServerRequest{
			ProjectId: s.w.Product.ID, ResourceServerId: s.messages.Row.GetResourceServerId(),
		})
		s.w.Pass(11 * time.Second)
		assert.NotEmpty(t, s.works.Renews(), "every grant is over")
		assert.Empty(t, programList(s.alice))
	})
	places := map[string]pb.ProgramPlaces{
		"places of one's own space": pb.ProgramPlaces_PROGRAM_PLACES_OWN_SPACE,
		"places of companies":       pb.ProgramPlaces_PROGRAM_PLACES_TENANTS,
	}
	for name, value := range places {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newProgramStory(t)
			acme := raceAcme(s.w)
			bob := raceBob(acme)
			acme.Admin().SetRule(programAttackTakes())
			s.messages.Changed(func(set *pb.ResourceServerSettings) { set.Places = value })
			sees := s.w.Product.NewProgram("Desk Helper", ByItsAddress).Asks(bob, s.messages, programAttackReads).Sees()
			own := programAttackState(sees, "") == pb.ProgramPlaceState_PROGRAM_PLACE_STATE_OPEN
			company := programAttackState(sees, acme.ID) == pb.ProgramPlaceState_PROGRAM_PLACE_STATE_OPEN
			Equal(t, "her own space and Acme", []bool{own, company},
				[]bool{value == pb.ProgramPlaces_PROGRAM_PLACES_OWN_SPACE, value == pb.ProgramPlaces_PROGRAM_PLACES_TENANTS})
		})
	}
	t.Run("the same by the staff of the host", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		staff, id := s.w.Staffed(), s.messages.Row.GetResourceServerId()
		set := proto.CloneOf(s.messages.Row.GetSettings())
		only(set, programAttackReads)
		Do(s.w, staff.AdminUpdateResourceServer, &pb.AdminUpdateResourceServerRequest{
			ProjectId: s.w.Product.ID, ResourceServerId: id, Settings: set, ExpectedRevision: s.messages.Row.GetRevision(),
		})
		s.w.Pass(11 * time.Second)
		Equal(t, "changing", s.works.Calls(programAttackWrites), http.StatusForbidden)
		Do(s.w, staff.AdminRotateResourceServerSecret, &pb.AdminRotateResourceServerSecretRequest{
			ProjectId: s.w.Product.ID, ResourceServerId: id,
		})
		said := programAttackAsksAs(s.w.Product, id, s.messages.Secret, s.works.Access, s.w.newNetwork())
		Equal(t, "the old secret", said.status, http.StatusUnauthorized)
		Do(s.w, staff.AdminDeleteResourceServer, &pb.AdminDeleteResourceServerRequest{ProjectId: s.w.Product.ID, ResourceServerId: id})
		assert.NotEmpty(t, s.works.Renews(), "every grant is over")
	})
}

// After each cause every program is asked and renews: it ended where it had to and is unharmed elsewhere.
func TestWhatEndsAProgram(t *testing.T) {
	t.Parallel()
	type story struct {
		*programStory
		acme, beta          *Company
		admin               *Visit
		bob                 *Device
		own, atAcme, atBeta *Connected
	}
	tell := func(t *testing.T, options ...Option) *story {
		s := newProgramStory(t, options...)
		acme := raceAcme(s.w)
		beta := s.w.Company("Beta", s.w.Person("carol@beta.example"), "beta.example")
		// An address of his own: one at Acme's domain is Acme's to take back with his place.
		bob := s.w.Person("bob@example.net").SignUp()
		attackPlace(acme, bob, identity.RoleMember)
		attackPlace(beta, bob, identity.RoleMember)
		acme.Admin().SetRule(programAttackTakes())
		beta.Admin().SetRule(programAttackTakes())
		bob.Recently()
		lets := func(name string, where ...Answering) *Connected {
			return s.w.Product.NewProgram(name, ByItsAddress).Asks(bob, s.messages, programAttackReads).Yes(where...)
		}
		return &story{
			programStory: s, acme: acme, beta: beta, admin: acme.Admin(), bob: bob,
			own: lets("Home Helper"), atAcme: lets("Acme Helper", InCompany(acme)), atBeta: lets("Beta Helper", InCompany(beta)),
		}
	}
	after := func(s *story, what string, own, acme, beta bool) {
		s.w.T.Helper()
		s.w.Pass(11 * time.Second)
		for _, one := range []struct {
			name  string
			c     *Connected
			lives bool
		}{{"own space", s.own, own}, {"Acme", s.atAcme, acme}, {"Beta", s.atBeta, beta}} {
			want, word := http.StatusOK, ""
			if !one.lives {
				want, word = http.StatusUnauthorized, "invalid_grant"
			}
			Equal(s.w.T, what+": the service, for "+one.name, one.c.Calls(programAttackReads), want)
			Equal(s.w.T, what+": a renewal, for "+one.name, one.c.Renews(), word)
		}
	}
	member := func(s *story) (string, string) { return s.acme.ID, s.bob.Person.ID }
	pause := func(s *story) {
		s.admin.Device.Recently()
		tenant, user := member(s)
		Do(s.w, s.admin.SuspendTenantMember, &pb.SuspendTenantMemberRequest{TenantId: tenant, UserId: user})
	}
	causes := []struct {
		name            string
		does            func(*story)
		own, acme, beta bool
	}{
		{"signed out everywhere", func(s *story) {
			s.bob.Recently()
			Do(s.w, s.bob.SignOutEverywhere, &pb.SignOutEverywhereRequest{})
		}, false, false, false},
		{"the way he proved by taken back", func(s *story) {
			const other = "bob@other.example" // Both his places hang on the first one, so he moves them.
			s.bob.Person.NowReads(other)
			s.bob.Again()
			s.bob.Add(s.bob.Person.Code(other))
			for _, c := range []*Company{s.acme, s.beta} {
				Do(s.w, s.bob.SetMembershipAddress, kindsMoveTo(s.bob, c, other))
			}
			Do(s.w, s.bob.RemoveIdentifier, &pb.RemoveIdentifierRequest{IdentifierId: s.bob.Has("bob@example.net").GetId()})
		}, false, false, false},
		{"place ended", func(s *story) {
			s.admin.Device.Recently()
			tenant, user := member(s)
			Do(s.w, s.admin.RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: tenant, UserId: user})
		}, true, false, true},
		{"a pause", pause, true, false, true},
		{"Acme suspended", func(s *story) {
			Do(s.w, s.w.Staffed().AdminSuspendTenant, &pb.AdminSuspendTenantRequest{
				ProjectId: s.w.Product.ID, TenantId: s.acme.ID, Reason: "Under review",
			})
		}, true, false, true},
		{"account held", func(s *story) {
			staff := s.w.Product.Staff(identity.RoleAdmin)
			Do(s.w, staff.DeactivateUser, &pb.DeactivateUserRequest{UserId: s.bob.Person.ID, Reason: "Somebody else has it"})
		}, false, false, false},
		{"account deleted", func(s *story) {
			s.bob.Recently()
			Do(s.w, s.bob.DeleteMyAccount, &pb.DeleteMyAccountRequest{})
		}, false, false, false},
	}
	for _, cause := range causes {
		t.Run(cause.name, func(t *testing.T) {
			t.Parallel()
			s := tell(t)
			after(s, "before the cause", true, true, true)
			cause.does(s)
			after(s, cause.name, cause.own, cause.acme, cause.beta)
		})
	}
	t.Run("password changed", func(t *testing.T) {
		t.Parallel()
		s := newProgramStory(t)
		s.alice.SetPassword("A first long secret 71!")
		s.alice.Recently()
		c := s.w.Product.NewProgram("Home Helper", ByItsAddress).Asks(s.alice, s.messages, programAttackReads).Yes()
		Do(s.w, s.alice.ChangePassword, &pb.ChangePasswordRequest{
			CurrentPassword: "A first long secret 71!", NewPassword: "A second long secret 82!",
		})
		programDead(c, "after the password changed")
	})
	t.Run("merged into another account", func(t *testing.T) {
		t.Parallel()
		s := newProgramStory(t, mergeOn())
		other := s.w.Person("alice.old@example.net")
		old := other.SignUp()
		c := s.w.Product.NewProgram("Old Helper", ByItsAddress).Asks(old, s.messages, programAttackReads).Yes()
		s.w.Pass(codeEvery)
		s.alice.Renew()
		s.alice.Recently()
		proof := s.alice.Shown(other.Code("alice.old@example.net"))
		Do(s.w, s.alice.MergeAccounts, &pb.MergeAccountsRequest{ProofId: proof})
		programDead(c, "after the accounts became one")
		assert.Empty(t, programList(s.alice), "the account that stays has none of the other's")
	})
	t.Run("the app removed", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		app := s.admin.AddApp("Acme Desk", pb.AppKind_APP_KIND_OIDC, func(set *pb.OIDCClientSettings) {
			set.ActsAt = []*pb.ProgramReach{{Resource: s.messages.Server.URL}}
		})
		g := s.w.Product.NewProgram("Acme Desk", ByItsAddress)
		g.Kind = AsAnApp
		g.actsAs(app)
		c := g.Asks(s.bob, s.messages, programAttackReads).Yes(InCompany(s.acme))
		s.admin.Device.Recently()
		Do(s.w, s.admin.RemoveTenantApp, &pb.RemoveTenantAppRequest{TenantId: s.acme.ID, ClientId: g.ID})
		line := s.admin.Audited("program_ended", s.bob.Person, func(*pb.TenantAuditEvent) {})
		Equal(t, "who ended it", line.GetActorUserId(), s.admin.Device.Person.ID)
		assert.Len(t, programList(s.bob), 3, "his list has the three others at once")
		s.w.Pass(11 * time.Second)
		assert.NotEmpty(t, c.Renews(), "a renewal of a removed app")
		after(s, "the other programs", true, true, true)
	})
	t.Run("unused for ninety days", func(t *testing.T) {
		t.Parallel()
		s := newProgramStory(t)
		lets := func(name string) *Connected {
			return s.w.Product.NewProgram(name, ByItsAddress).Asks(s.alice, s.messages, programAttackReads).Yes()
		}
		used, idle := lets("Used Helper"), lets("Idle Helper")
		s.w.Pass(89 * Day)
		require.Empty(t, used.Renews(), "one use on the 89th day")
		s.w.Pass(2 * Day)
		assert.Empty(t, used.Renews())
		// The sweeps end a grant that nobody uses and drop an unused program with its row (internal/grant/sweeps.go),
		// so the program may be told it is unknown. What must hold is that its token is dead.
		assert.NotEmpty(t, idle.Renews())
		Equal(t, "the unused one", idle.Calls(programAttackReads), http.StatusUnauthorized)
	})
	t.Run("its last day", func(t *testing.T) {
		t.Parallel()
		s := newProgramStory(t, Set("ways.programs.longest_days", 10))
		c := s.w.Product.NewProgram("Home Helper", ByItsAddress).Asks(s.alice, s.messages, programAttackReads).Yes()
		s.w.Pass(9 * Day)
		require.Empty(t, c.Renews())
		s.w.Pass(2 * Day)
		programDead(c, "after its last day")
	})
	t.Run("one session signed out", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		s.bob.SignOut()
		after(s, "after one sign-out", true, true, true)
	})
	over := map[string][2]func(*story){
		"let in again after a pause": {pause, func(s *story) {
			s.admin.Device.Recently()
			tenant, user := member(s)
			Do(s.w, s.admin.RestoreTenantMember, &pb.RestoreTenantMemberRequest{TenantId: tenant, UserId: user})
		}},
		"let in again after Acme is back": {func(s *story) {
			Do(s.w, s.w.Staffed().AdminSuspendTenant, &pb.AdminSuspendTenantRequest{
				ProjectId: s.w.Product.ID, TenantId: s.acme.ID, Reason: "Under review",
			})
		}, func(s *story) {
			Do(s.w, s.w.Staffed().AdminRestoreTenant, &pb.AdminRestoreTenantRequest{
				ProjectId: s.w.Product.ID, TenantId: s.acme.ID, Reason: "Looked at",
			})
		}},
	}
	for name, both := range over {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := tell(t)
			both[0](s)
			after(s, "while it lasts", true, false, true)
			both[1](s)
			after(s, "when it is over", true, false, true)
			s.bob.Again()
			s.bob.Enter(s.acme)
			again := s.w.Product.NewProgram("Next Helper", ByItsAddress).Asks(s.bob, s.messages, programAttackReads).Yes(InCompany(s.acme))
			Equal(t, "one yes lets in again", again.Calls(programAttackReads), http.StatusOK)
		})
	}
	t.Run("the reason", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		for _, grant := range programList(s.bob) {
			if grant.GetProgram().GetName() == "Home Helper" { // His place ends the one at Acme, and he this one.
				programEnds(s.bob, grant.GetGrantId())
			}
		}
		causes[2].does(s)
		s.w.Settle()
		assert.Len(t, s.w.Events.Heard("program.ended"), 2)
		assert.Positive(t, s.w.Log.Count("program_ended", "why", "ended_by_person"))
		assert.Positive(t, s.w.Log.Count("program_ended", "why", "access_changed"))
	})
}

// People and admins get one mail each when a program is let in, asked for, answered or ended, in their language.
func TestMailTellsOfPrograms(t *testing.T) {
	t.Parallel()
	type story struct {
		*programStory
		acme                              *Company
		boss                              *Device
		admin                             *Visit
		g                                 *Program
		connected, asked, answered, ended string
	}
	tell := func(t *testing.T, rule ...func(*pb.ProgramRule)) *story {
		s := newProgramStory(t, Set("ways.programs.tokens_by_hand", true))
		acme := raceAcme(s.w)
		s.alice = raceBob(acme)
		admin := acme.Admin()
		admin.SetRule(programAttackTakes(rule...))
		return &story{
			programStory: s, acme: acme, boss: acme.Founder, admin: admin,
			g:         s.w.Product.NewProgram("Desk Helper", ByItsAddress),
			connected: "program_connected", asked: "program_asked", answered: "program_answered", ended: "program_ended",
		}
	}
	mails := func(d *Device, kind string) []Letter {
		d.w.T.Helper()
		d.w.Settle()
		var found []Letter
		for _, name := range d.Person.Names {
			for _, letter := range d.w.Post.To(name) {
				if letter.Kind == kind {
					found = append(found, letter)
				}
			}
		}
		return found
	}
	one := func(d *Device, kind string) Letter {
		d.w.T.Helper()
		found := mails(d, kind)
		if len(found) != 1 {
			d.w.T.Fatalf("%d mails of the kind %q came, where one must", len(found), kind)
		}
		return found[0]
	}
	noSecrets := func(s *story, letter Letter, secrets ...string) {
		s.w.T.Helper()
		for _, secret := range secrets {
			assert.NotContains(s.w.T, letter.Subject+letter.Text+letter.HTML, secret, "no token or code in a mail")
		}
		inText, inHTML := letter.links(s.w)
		for _, link := range append(inText, inHTML...) {
			at, err := url.Parse(link.href)
			require.NoError(s.w.T, err)
			Equal(s.w.T, "no link but the product's own", at.Host, s.w.productOf(letter).shows().linkHost)
		}
	}
	lets := func(s *story) *Connected {
		s.w.T.Helper()
		return s.g.Asks(s.alice, s.messages, programAttackReads).Yes(InCompany(s.acme))
	}
	wishes := func(s *story, g *Program) {
		s.w.T.Helper()
		sees := g.Asks(s.alice, s.messages, programAttackReads).Sees()
		Do(s.w, s.alice.AskTenantForProgram, &pb.AskTenantForProgramRequest{
			RequestId: sees.GetRequestId(), TenantId: s.acme.ID, Note: "For my reports",
		})
	}
	listed := func(r *pb.ProgramRule) { r.Allowed = pb.ProgramsAllowed_PROGRAMS_ALLOWED_LISTED }
	says := func(s *story, g *Program, word pb.ProgramWord, note string) {
		s.w.T.Helper()
		s.admin.Device.Recently()
		var revision int64
		for _, p := range Do(s.w, s.admin.ListTenantPrograms, &pb.ListTenantProgramsRequest{TenantId: s.acme.ID}).GetPrograms() {
			if p.GetProgram().GetClientId() == g.ID {
				revision = p.GetRevision()
			}
		}
		Do(s.w, s.admin.SetTenantProgram, &pb.SetTenantProgramRequest{
			TenantId: s.acme.ID, ClientId: g.ID, Word: word, Note: note, ExpectedRevision: revision,
		})
	}
	// Every case is one mail of the four, read in English and in German.
	cases := map[string]struct {
		kind  string
		rule  []func(*pb.ProgramRule)
		cause func(*story) (reader *Device, says []string, secrets []string)
	}{
		"let in": {"program_connected", nil, func(s *story) (*Device, []string, []string) {
			c := lets(s)
			return s.alice, []string{"Desk Helper", "Messages", "Acme"}, []string{c.Access, c.Refresh}
		}},
		"asked": {"program_asked", []func(*pb.ProgramRule){listed}, func(s *story) (*Device, []string, []string) {
			wishes(s, s.g)
			return s.boss, []string{"Desk Helper", "Acme"}, nil
		}},
		"answered": {"program_answered", []func(*pb.ProgramRule){listed}, func(s *story) (*Device, []string, []string) {
			wishes(s, s.g)
			says(s, s.g, pb.ProgramWord_PROGRAM_WORD_REFUSED, "We use another one")
			return s.alice, []string{"Desk Helper", "We use another one"}, nil
		}},
		"ended": {"program_ended", nil, func(s *story) (*Device, []string, []string) {
			c := lets(s)
			programAttackSays(s.w.Product, s.g.ID, pb.ProgramWord_PROGRAM_WORD_REFUSED, "", "It copies mail")
			return s.alice, []string{"Desk Helper", "Messages", "It copies mail"}, []string{c.Access, c.Refresh}
		}},
	}
	for name, mail := range cases {
		for _, language := range []string{"en", "de"} {
			t.Run(name+" in "+language, func(t *testing.T) {
				t.Parallel()
				s := tell(t, mail.rule...)
				if language == "de" {
					mailGreeting(s.w.Product, language, mail.kind)
					for _, d := range []*Device{s.alice, s.boss} {
						d.Renew()
						Do(s.w, d.UpdateProfile, &pb.UpdateProfileRequest{Name: "Reader", Language: language})
					}
				}
				reader, words, secrets := mail.cause(s)
				if language == "de" {
					words = words[:1] // The product's own words name the program, and leave the rest out.
				}
				letter := one(reader, mail.kind)
				mailSays(s.w, letter, words...)
				if language == "de" {
					mailIsIn(s.w, letter, language)
				}
				noSecrets(s, letter, secrets...)
			})
		}
	}
	t.Run("to every address of her own", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		s.w.Pass(codeEvery)
		s.alice.Renew()
		s.alice.Recently()
		s.alice.Person.NowReads("bob@example.net")
		s.alice.Add(s.alice.Person.Code("bob@example.net"))
		lets(s)
		s.w.Settle()
		assert.Len(t, mails(s.alice, s.connected), 1)
		for _, letter := range s.w.Post.To("bob@acme.example") {
			assert.NotEqual(t, s.connected, letter.Kind, "her company runs that mailbox")
		}
	})
	t.Run("once a day", func(t *testing.T) {
		t.Parallel()
		s := tell(t, listed)
		wishes(s, s.g)
		wishes(s, s.w.Product.NewProgram("Other Helper", ByItsAddress))
		assert.Len(t, mails(s.boss, s.asked), 1)
		s.w.Pass(Day + time.Hour)
		s.alice.Renew()
		wishes(s, s.w.Product.NewProgram("Third Helper", ByItsAddress))
		assert.Len(t, mails(s.boss, s.asked), 2)
	})
	t.Run("answered, one of each, and nothing for who did not ask", func(t *testing.T) {
		t.Parallel()
		s := tell(t, listed)
		other := s.w.Product.NewProgram("Other Helper", ByItsAddress)
		quiet := attackMember(s.acme, "fay@acme.example", identity.RoleMember)
		s.alice.Renew()
		wishes(s, s.g)
		wishes(s, other)
		says(s, s.g, pb.ProgramWord_PROGRAM_WORD_ALLOWED, "Go ahead")
		says(s, other, pb.ProgramWord_PROGRAM_WORD_REFUSED, "Not this one")
		assert.Len(t, mails(s.alice, s.answered), 2)
		assert.Empty(t, mails(quiet, s.answered))
	})
	t.Run("nothing for her own end or a time that ran out", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		lets(s)
		programEnds(s.alice, programList(s.alice)[0].GetGrantId())
		lets(s)
		s.w.Pass(400 * Day)
		assert.Empty(t, mails(s.alice, s.ended))
	})
	t.Run("a copied token", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		c := lets(s)
		copied := c.Copy()
		require.Empty(t, c.Renews())
		require.Empty(t, c.Renews(), "what it got is used, so the old one is a copy")
		s.w.Pass(2 * time.Minute)
		require.NotEmpty(t, copied.Renews())
		mailSays(s.w, one(s.alice, s.ended), "Desk Helper")
	})
	t.Run("a token made by hand in her own space", func(t *testing.T) {
		t.Parallel()
		s := newProgramStory(t, Set("ways.programs.tokens_by_hand", true))
		s.alice.MakePasskey("Alice's phone")
		programNames(s.alice)
		_, token := programAttackMakes(s.alice, programAttackTokenByHand(s.messages, "Night script"))
		letter := one(s.alice, "program_connected")
		mailSays(s.w, letter, "Night script", "Messages")
		assert.NotContains(t, letter.Text+letter.HTML, token)
	})
	t.Run("a name that looks like an address", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		s.g = s.w.Product.NewProgram("www.prize.example", ByItsAddress)
		s.g.Asks(s.alice, s.messages, programAttackReads).Yes() // The mail goes when the program has its tokens.
		letter := one(s.alice, s.connected)
		inText, inHTML := letter.links(s.w)
		for _, link := range append(inText, inHTML...) {
			assert.NotContains(t, link.href, "prize.example", "a name is no link")
		}
	})
	t.Run("sent once when the relay is back", func(t *testing.T) {
		t.Parallel()
		s := tell(t)
		s.w.Post.Is(Failing)
		lets(s)
		s.w.Pass(time.Minute)
		s.w.Post.Is(Well)
		s.w.Pass(time.Hour)
		s.w.Pass(time.Hour)
		assert.Len(t, mails(s.alice, s.connected), 1)
	})
}

// A new product knows nothing of programs until it is turned on, and turning it off again serves none.
func TestProgramsStartOff(t *testing.T) {
	t.Parallel()
	forms := []string{"/.well-known/oauth-authorization-server", "/.well-known/oauth-authorization-server/"}
	metadata := func(p *Product) int {
		p.w.T.Helper()
		d := p.w.Person("visitor@example.com").Device("Visitor")
		return programAttackOpens(d, "https://"+p.Host+forms[0]).status
	}
	t.Run("off, on, off, on", func(t *testing.T) {
		t.Parallel()
		w := New(t)
		alice := w.Person("alice@example.com").SignUp()
		Equal(t, "the metadata of a new product", metadata(w.Product), http.StatusNotFound)
		asked := programAttackOpens(alice, "https://"+w.Product.Host+programAttackAsksAt+"?response_type=code")
		assert.GreaterOrEqual(t, asked.status, http.StatusBadRequest, "no request is taken")
		assert.Empty(t, Do(w, alice.ListMyPrograms, &pb.ListMyProgramsRequest{}).GetGrants(), "nothing acts for her")
		alice.Works()

		w.Product.SetSetting("ways.programs.on", true)
		w.Pass(programAttackMinute)
		alice.Renew()
		Equal(t, "the metadata once on, without a restart", metadata(w.Product), http.StatusOK)
		messages := w.Product.AddProgramService("Messages")
		g := w.Product.NewProgram("Desk Helper", ByItsAddress)
		c := g.Asks(alice, messages, programAttackReads).Yes()
		left := g.Asks(alice, messages, programAttackReads).Yes()
		Equal(t, "what reading answers", c.Calls(programAttackReads), http.StatusOK)

		knows, err := g.knowing(t.Context(), messages)
		require.NoError(t, err)
		w.Product.SetSetting("ways.programs.on", false)
		w.Pass(programAttackMinute)
		Equal(t, "the service, off", c.Calls(programAttackReads), http.StatusUnauthorized)
		assert.NotEmpty(t, c.Renews(), "no renewal while off")
		_, refused := g.posts(t.Context(), alice, knows.Revoke, url.Values{"token": {left.Refresh}})
		assert.Nil(t, refused, "leaving still works")

		w.Product.SetSetting("ways.programs.on", true)
		w.Pass(programAttackMinute)
		assert.Empty(t, c.Renews(), "those not run out go on")
		Equal(t, "what reading answers again", c.Calls(programAttackReads), http.StatusOK)
		assert.NotEmpty(t, left.Renews(), "the one that left stays gone")
	})
	t.Run("the metadata in both forms of address", func(t *testing.T) {
		t.Parallel()
		w := New(t)
		d := w.Person("visitor@example.com").Device("Visitor")
		for _, path := range []string{forms[0], forms[1] + w.Product.ID} {
			said := programAttackOpens(d, "https://"+w.Product.Host+path)
			Equal(t, "off, at "+path, said.status, http.StatusNotFound)
		}
		w.Product.SetSetting("ways.programs.on", true)
		w.Pass(programAttackMinute)
		Equal(t, "on, at the issuer's address", programAttackOpens(d, "https://"+w.Product.Host+forms[0]).status, http.StatusOK)
	})
	t.Run("another product of the same server stays off", func(t *testing.T) {
		t.Parallel()
		w := New(t, Set("ways.programs.on", true))
		other := w.Another("Quay", Setting{"ways.programs.on", false})
		Equal(t, "the product that is on", metadata(w.Product), http.StatusOK)
		Equal(t, "the other product", metadata(other), http.StatusNotFound)
	})
	t.Run("a setting beyond bounds", func(t *testing.T) {
		t.Parallel()
		w := New(t)
		for path, value := range map[string]any{
			"ways.programs.token_seconds": 601, "ways.programs.longest_days": 3651, "ways.programs.unused_days": 0,
			"ways.programs.by_hand_days": 367, "ways.programs.most_grants": 0, "ways.programs.registrations_an_hour": 1001,
		} {
			assert.NotNil(t, w.Product.RefusedSetting(path, value), path)
		}
	})
}
