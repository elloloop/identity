//go:build e2e

package ways

import (
	"context"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/refusal"
)

const (
	peopleNumber = "+447700900123"
	peopleSecret = "Correct-Horse-9"
	// peopleLate is longer than a proof is recent, and than a token of the person's own space lasts.
	peopleLate = 16 * time.Minute
)

// peopleFails runs do in a World whose test may fail, and wants it to fail with these words.
func peopleFails(t *testing.T, w *World, want string, do func()) {
	t.Helper()
	assert.Contains(t, productFails(t, w, do).told(), want)
}

// peopleIn makes one case of a test the one that fails when something goes wrong in the World its cases share.
func peopleIn(t *testing.T, w *World) {
	t.Helper()
	theirs := w.T
	w.T = t
	t.Cleanup(func() { w.T = theirs })
}

// peopleSession is the id of a device's session, as the list of the person's sessions shows it.
func peopleSession(t *testing.T, d *Device) string {
	t.Helper()
	for _, one := range Do(d.w, d.ListMySessions, &pb.ListMySessionsRequest{}).GetSessions() {
		if one.GetCurrent() {
			return one.GetSessionId()
		}
	}
	t.Fatalf("no session on the list is the one on %q, which asks", d.Name)
	return ""
}

// peopleMistype makes a proof that waits for a code be answered with another one than the letter has.
func peopleMistype(p *Proof) {
	r := &pb.FinishProofRequest{}
	p.key.Answer(p.d.w, p.Asked, r)
	first := "0"
	if strings.HasPrefix(r.GetCode(), first) {
		first = "1"
	}
	p.key = Typed{Code: first + r.GetCode()[1:]}
}

// peopleNotShown is a code that an authenticator shows neither now nor a minute before or after.
func peopleNotShown(t *testing.T, app *Authenticator) string {
	t.Helper()
	shown := map[string]bool{}
	for step := -2; step <= 2; step++ {
		at := app.w.Clock.Now().Add(time.Duration(step*authenticatorSeconds) * time.Second)
		code, err := authenticatorCode(app.Secret, at)
		require.NoError(t, err)
		shown[code] = true
	}
	for digit := range len(shown) + 1 {
		if code := strings.Repeat(strconv.Itoa(digit), codeDigits); !shown[code] {
			return code
		}
	}
	t.Fatal("an authenticator shows every code")
	return ""
}

// peopleService stands for the service where a test says what a proof leads to and what an account has. It takes every
// token, and keeps what it was sent.
type peopleService struct {
	identityv1connect.UnimplementedIdentityServiceHandler
	clock *Clock
	// leads is what a proof leads to when it is answered.
	leads func(r *pb.FinishProofRequest) *pb.FinishProofResponse
	// who is the account of every session, keeps is whether a renewal leaves the refresh token as it was, and added is
	// what AddIdentifier answers.
	who         string
	keeps       bool
	added       *pb.Identifier
	identifiers []*pb.Identifier
	tenants     []*pb.UserTenant

	mu       sync.Mutex
	started  int
	finished []*pb.FinishProofRequest
	asked    http.Header
}

// peopleStandIn is a World whose service is a stand-in. No letters come in it, so its people sign in by passwords.
func peopleStandIn(t *testing.T) (*World, *peopleService) {
	t.Helper()
	w := worldOf(t, 0, nil)
	s := &peopleService{clock: w.Clock}
	_, handler := identityv1connect.NewIdentityServiceHandler(s)
	w.nodes = append(w.nodes, worldNode(t, w, handler))
	w.Product = &Product{w: w, ID: "p-1", Host: "auth.harbour.example", Name: "Harbour"}
	return w, s
}

func (s *peopleService) StartProof(context.Context, *connect.Request[pb.StartProofRequest]) (*connect.Response[pb.StartProofResponse], error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.started++
	return connect.NewResponse(&pb.StartProofResponse{
		ProofId: "proof-" + strconv.Itoa(s.started), ExpiresAt: timestamppb.New(s.clock.Now().Add(time.Minute)),
	}), nil
}

func (s *peopleService) FinishProof(_ context.Context, r *connect.Request[pb.FinishProofRequest]) (*connect.Response[pb.FinishProofResponse], error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.finished = append(s.finished, proto.CloneOf(r.Msg))
	answer := s.leads(r.Msg)
	if answer.GetProofId() == "" {
		answer.ProofId = r.Msg.GetProofId()
	}
	return connect.NewResponse(answer), nil
}

func (s *peopleService) GetCurrentUser(_ context.Context, r *connect.Request[pb.GetCurrentUserRequest]) (*connect.Response[pb.GetCurrentUserResponse], error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.asked = r.Header().Clone()
	return connect.NewResponse(&pb.GetCurrentUserResponse{User: &pb.User{Id: s.who}}), nil
}

func (s *peopleService) RefreshToken(_ context.Context, r *connect.Request[pb.RefreshTokenRequest]) (*connect.Response[pb.RefreshTokenResponse], error) {
	refresh := r.Msg.GetRefreshToken()
	if !s.keeps {
		refresh = "next-" + refresh
	}
	return connect.NewResponse(&pb.RefreshTokenResponse{AccessToken: "access-by-" + refresh, RefreshToken: refresh}), nil
}

func (s *peopleService) AddIdentifier(context.Context, *connect.Request[pb.AddIdentifierRequest]) (*connect.Response[pb.AddIdentifierResponse], error) {
	return connect.NewResponse(&pb.AddIdentifierResponse{Identifier: s.added}), nil
}

func (s *peopleService) ListIdentifiers(context.Context, *connect.Request[pb.ListIdentifiersRequest]) (*connect.Response[pb.ListIdentifiersResponse], error) {
	return connect.NewResponse(&pb.ListIdentifiersResponse{Identifiers: s.identifiers}), nil
}

func (s *peopleService) ListMyTenants(context.Context, *connect.Request[pb.ListMyTenantsRequest]) (*connect.Response[pb.ListMyTenantsResponse], error) {
	return connect.NewResponse(&pb.ListMyTenantsResponse{Tenants: s.tenants}), nil
}

// peopleSignedIn is what a proof leads to that opens an account.
func peopleSignedIn(who string) *pb.FinishProofResponse {
	return &pb.FinishProofResponse{Result: &pb.FinishProofResponse_SignedIn{SignedIn: &pb.SignedIn{
		User: &pb.User{Id: who}, AccessToken: "access-of-" + who, RefreshToken: "refresh-of-" + who,
	}}}
}

// peopleProved is what a proof leads to that a session or one call uses.
func peopleProved() *pb.FinishProofResponse {
	return &pb.FinishProofResponse{Result: &pb.FinishProofResponse_Proved{Proved: &pb.Proved{}}}
}

// peoplePicks leads to a choice of these accounts, and then to the one that is picked.
func peoplePicks(accounts ...string) func(*pb.FinishProofRequest) *pb.FinishProofResponse {
	return func(r *pb.FinishProofRequest) *pb.FinishProofResponse {
		if picked := r.GetPickUserId(); picked != "" {
			return peopleSignedIn(picked)
		}
		pick := &pb.AccountPick{}
		for _, one := range accounts {
			pick.Accounts = append(pick.Accounts, &pb.AccountChoice{UserId: one})
		}
		return &pb.FinishProofResponse{Result: &pb.FinishProofResponse_Pick{Pick: pick}}
	}
}

func TestALostMailboxCannotBeRead(t *testing.T) {
	t.Parallel()
	// reads types the code of a letter that comes to alice@acme.example.
	reads := func(t *testing.T, w *World, who *Person) string {
		t.Helper()
		key := who.Code(keysAddress)
		key.Start(&pb.StartProofRequest{})
		keysLetter(t, w, keysAddress, "418302")
		return keysTyped(w, key, keysAsked("p-1", keysAddress, codeDigits))
	}
	t.Run("lost", func(t *testing.T) {
		t.Parallel()
		w := postWorld(t)
		alice := w.Person(keysAddress, "alice@example.com")
		assert.Equal(t, "418302", reads(t, w, alice))
		alice.NoLongerReads("Alice@Acme.example")
		assert.Equal(t, []string{"alice@example.com"}, alice.Names)
		peopleFails(t, w, "a code to alice@acme.example cannot be read by somebody who reads [alice@example.com]", func() {
			reads(t, w, alice)
		})
	})
	t.Run("lost, and given to somebody else", func(t *testing.T) {
		t.Parallel()
		w := postWorld(t)
		alice, bob := w.Person("alice@example.com"), w.Person("bob@example.com")
		alice.NowReads(keysAddress)
		alice.NoLongerReads(keysAddress)
		bob.NowReads(keysAddress)
		assert.Equal(t, "418302", reads(t, w, bob))
		peopleFails(t, w, "cannot be read by somebody who reads", func() { reads(t, w, alice) })
	})
	t.Run("never theirs", func(t *testing.T) {
		t.Parallel()
		w := postWorld(t)
		alice := w.Person("alice@example.com")
		peopleFails(t, w, "bob@example.com cannot be taken from somebody who reads [alice@example.com]", func() {
			alice.NoLongerReads("bob@example.com")
		})
		assert.Equal(t, []string{"alice@example.com"}, alice.Names)
	})
}

func TestAHumanKeepsTheKeysTheyMade(t *testing.T) {
	t.Parallel()
	old, now := Password{Name: keysAddress, Secret: "Old-Horse-1"}, Password{Name: keysAddress, Secret: peopleSecret}
	passkey, atGoogle := &Passkey{}, (&Provider{Name: "google"}).Account(keysAddress)
	alice := &Person{}
	_, has := newestKey[Password](alice)
	assert.False(t, has)

	for _, key := range []Key{
		old, alice.Code(keysAddress), passkey, passkey, atGoogle, &Account{at: &CompanySignIn{}}, RecoveryCode("ABCDEFGH23"), now,
	} {
		alice.keeps(key)
	}
	assert.Equal(t, []Key{old, passkey, atGoogle, now}, alice.keys)

	newest, has := newestKey[Password](alice)
	assert.True(t, has)
	assert.Equal(t, now, newest)
	_, has = newestKey[*Authenticator](alice)
	assert.False(t, has)
}

func TestEveryDeviceHasANetwork(t *testing.T) {
	t.Parallel()
	for n, want := range map[uint32]string{
		1: "198.51.100.1", 254: "198.51.100.254", 255: "198.18.0.255", 1<<17 - 1: "198.19.255.255", 1 << 17: "198.18.0.0",
	} {
		assert.Equal(t, want, networkOf(n), "device %d", n)
	}

	w := postWorld(t)
	networks := map[string]bool{}
	for range 1000 {
		networks[w.newNetwork()] = true
	}
	assert.Len(t, networks, 1000)
	assert.Equal(t, "198.51.100.1", postWorld(t).newNetwork(), "another World goes on where this one is")
}

func TestADeviceCallsWithItsOwnToken(t *testing.T) {
	t.Parallel()
	w, s := peopleStandIn(t)
	alice := w.Person(keysAddress)
	laptop, phone := alice.Device("Laptop"), alice.Device("Phone")
	calls := func(d *Device) http.Header {
		Do(w, d.GetCurrentUser, &pb.GetCurrentUserRequest{})
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.asked
	}

	assert.Empty(t, calls(laptop).Values("Authorization"), "signed out")
	laptop.holds("access-1", "refresh-1")
	assert.Equal(t, []string{"Bearer access-1"}, calls(laptop).Values("Authorization"), "signed in")
	laptop.Renew()
	assert.Equal(t, []string{"Bearer access-by-next-refresh-1"}, calls(laptop).Values("Authorization"), "renewed")

	assert.Empty(t, calls(phone).Values("Authorization"), "the other device is signed out")
	phone.holds("access-2", "refresh-2")
	onLaptop, onPhone := calls(laptop), calls(phone)
	for _, header := range []string{"Authorization", "X-Forwarded-For", "User-Agent"} {
		assert.NotEqual(t, onLaptop.Get(header), onPhone.Get(header), header)
	}
	assert.Equal(t, "Phone", onPhone.Get("User-Agent"))
	assert.Equal(t, phone.Network, onPhone.Get("X-Forwarded-For"))
	assert.Equal(t, "en", onPhone.Get("Accept-Language"))

	for name, tokens := range map[string][2]string{"no access token": {"", "refresh-3"}, "no refresh token": {"access-3", ""}} {
		t.Run(name, func(t *testing.T) {
			peopleFails(t, w, `a session on "Phone" came without its two tokens`, func() { phone.holds(tokens[0], tokens[1]) })
			assert.Equal(t, "access-2", phone.Access)
		})
	}
}

func TestAnAppSaysWhereItWasOpened(t *testing.T) {
	t.Parallel()
	d := postWorld(t).Person(keysAddress).Device("Laptop")
	key := Password{Name: keysAddress, Secret: peopleSecret}
	Equal(t, "what begins the proof",
		d.beginning(key, pb.ProofUse_PROOF_USE_SIGN_IN, At(&Company{ID: "t-1"}), Invited("token-1")),
		&pb.StartProofRequest{
			Use: pb.ProofUse_PROOF_USE_SIGN_IN, Way: pb.Way_WAY_PASSWORD, Address: keysAddress,
			Product: "p-1", Language: "en", TenantId: "t-1", InvitationToken: "token-1",
		})
}

func TestBeginStartsOneProof(t *testing.T) {
	t.Parallel()
	w := New(t)
	alice := w.Person("alice@example.com")
	laptop := alice.SignUp()

	t.Run("a code to an address, signed out", func(t *testing.T) {
		peopleIn(t, w)
		bob := w.Person("bob@example.com")
		p := bob.Device("Laptop").Begin(bob.Code(bob.Names[0]), pb.ProofUse_PROOF_USE_SIGN_IN)
		assert.NotNil(t, p.Asked.GetCodeSent())
		assert.Len(t, w.Post.To(bob.Names[0]), 1)
	})
	t.Run("a passkey's options", func(t *testing.T) {
		peopleIn(t, w)
		p := alice.Device("Phone").Begin(&Passkey{}, pb.ProofUse_PROOF_USE_SIGN_IN)
		assert.Equal(t, keysSite, passkeyOptionsIn(w, p.Asked.GetPasskeyOptionsJson()).RPID)
	})
	t.Run("a provider's page", func(t *testing.T) {
		peopleIn(t, w)
		account := w.Provider("google").Account("carol@example.com")
		p := w.Person("carol@example.com").Device("Laptop").Begin(account, pb.ProofUse_PROOF_USE_SIGN_IN)
		assert.True(t, strings.HasPrefix(p.Asked.GetRedirectUrl(), "https://"), "the app has no page to go to")
	})
	t.Run("signed in", func(t *testing.T) {
		peopleIn(t, w)
		w.Pass(time.Minute)
		p := laptop.Begin(alice.Code(alice.Names[0]), pb.ProofUse_PROOF_USE_SESSION)
		assert.NotNil(t, p.Asked.GetCodeSent())
	})
	t.Run("refused", func(t *testing.T) {
		peopleIn(t, w)
		peopleFails(t, w, "StartProofRequest was refused: resource_exhausted", func() {
			laptop.Begin(alice.Code(alice.Names[0]), pb.ProofUse_PROOF_USE_SESSION)
		})
	})
}

func TestAProofHasAnIDAndATime(t *testing.T) {
	t.Parallel()
	w := postWorld(t)
	d, key := &Device{w: w}, Typed{Name: keysAddress}
	now := w.Clock.Now()
	assert.Equal(t, "p-1", d.begun(key, &pb.StartProofResponse{ProofId: "p-1", ExpiresAt: timestamppb.New(now.Add(1))}).Asked.GetProofId())
	for name, c := range map[string]struct {
		asked *pb.StartProofResponse
		says  string
	}{
		"no id": {
			&pb.StartProofResponse{ExpiresAt: timestamppb.New(now.Add(time.Minute))}, "a proof with ways.Typed was started and has no id",
		},
		"no time":      {&pb.StartProofResponse{ProofId: "p-1"}, "a proof with ways.Typed was started at 2031-03-04 12:00:00"},
		"over already": {&pb.StartProofResponse{ProofId: "p-1", ExpiresAt: timestamppb.New(now)}, "and can be answered until 2031-03-04 12:00:00"},
	} {
		t.Run(name, func(t *testing.T) {
			peopleFails(t, w, c.says, func() { d.begun(key, c.asked) })
		})
	}
}

func TestCannotBeginIsRefused(t *testing.T) {
	t.Parallel()
	w := New(t)
	alice := w.Person("alice@example.com")
	d, key := alice.Device("Laptop"), alice.Code("alice@example.com")

	t.Run("started after all", func(t *testing.T) {
		peopleIn(t, w)
		peopleFails(t, w, "StartProofRequest must be refused with resource_exhausted (proof_asked_too_soon), and was answered", func() {
			d.CannotBegin(key, pb.ProofUse_PROOF_USE_SIGN_IN, connect.CodeResourceExhausted, refusal.ProofAskedTooSoon)
		})
	})
	t.Run("a second code at once", func(t *testing.T) {
		peopleIn(t, w)
		refused := d.CannotBegin(key, pb.ProofUse_PROOF_USE_SIGN_IN, connect.CodeResourceExhausted, refusal.ProofAskedTooSoon)
		assert.NotEmpty(t, refused.Says)
		assert.Len(t, w.Post.To("alice@example.com"), 1)
	})
	t.Run("to a session there is not", func(t *testing.T) {
		peopleIn(t, w)
		d.CannotBegin(&Passkey{}, pb.ProofUse_PROOF_USE_SESSION, connect.CodeUnauthenticated, refusal.ProofNeedsSession)
	})
}

func TestFinishAnswersAProof(t *testing.T) {
	t.Parallel()
	w := New(t)
	begins := func(d *Device) *Proof {
		return d.Begin(d.Person.Code(d.Person.Names[0]), pb.ProofUse_PROOF_USE_SIGN_IN)
	}

	t.Run("a session, and the same one when it is finished again", func(t *testing.T) {
		peopleIn(t, w)
		d := w.Person("alice@example.com").Device("Laptop")
		p := begins(d)
		one := p.Finish(MakingAnAccount).GetSignedIn()
		require.NotNil(t, one)
		assert.True(t, one.GetNewAccount())
		assert.Empty(t, d.Access, "Finish took the session")
		other := p.Finish(MakingAnAccount).GetSignedIn()
		require.NotNil(t, other)
		assert.Equal(t, one.GetUser().GetId(), other.GetUser().GetId())

		d.holds(one.GetAccessToken(), one.GetRefreshToken())
		session := peopleSession(t, d)
		d.holds(other.GetAccessToken(), other.GetRefreshToken())
		assert.Equal(t, session, peopleSession(t, d))

		w.Pass(2 * time.Minute)
		peopleFails(t, w, "FinishProofRequest was refused", func() { p.Finish(MakingAnAccount) })
	})
	t.Run("more to prove", func(t *testing.T) {
		peopleIn(t, w)
		bob := w.Person("bob@example.com")
		app := bob.SignUp().MakeAuthenticator()
		w.Pass(time.Minute)
		next := begins(bob.Device("Phone")).Finish().GetNext()
		assert.True(t, stepTakes(next, app))
		assert.False(t, stepTakes(next, bob.Code(bob.Names[0])))
	})
	t.Run("a proof for one call", func(t *testing.T) {
		peopleIn(t, w)
		carol := w.Person("carol@example.com", "carol@acme.example")
		p := carol.SignUp().Begin(carol.Code("carol@acme.example"), pb.ProofUse_PROOF_USE_ONE_CALL)
		assert.NotNil(t, p.Finish().GetProved())
	})
	t.Run("a name nobody has, and then its account", func(t *testing.T) {
		peopleIn(t, w)
		acme := w.Company("Acme", w.Person("owner@acme.example"), "acme.example")
		opened := Invited(signInToken(w, acme.Admin().Invite("dora@example.com").Letter.Link(w)))
		dora := w.Person("dora@example.com")
		p := dora.Device("Phone").Begin(dora.Code("dora@example.com"), pb.ProofUse_PROOF_USE_SIGN_IN, opened)
		require.True(t, p.Finish().GetUnheld().GetInvited())
		assert.True(t, p.Finish(MakingAnAccount).GetSignedIn().GetNewAccount())
	})
	t.Run("refused", func(t *testing.T) {
		peopleIn(t, w)
		p := begins(w.Person("eve@example.com").Device("Phone"))
		peopleMistype(p)
		peopleFails(t, w, "FinishProofRequest was refused: unauthenticated", func() { p.Finish(MakingAnAccount) })
	})
}

func TestFinishPicksAnAccount(t *testing.T) {
	t.Parallel()
	w, s := peopleStandIn(t)
	s.leads = peoplePicks("u-bob", "u-alice")
	alice := w.Person(keysAddress)
	alice.ID = "u-alice"
	key := Password{Name: keysAddress, Secret: peopleSecret}
	p := alice.Device("Phone").Begin(key, pb.ProofUse_PROOF_USE_SIGN_IN)

	assert.Len(t, p.Finish().GetPick().GetAccounts(), 2)
	p.Finish()
	assert.Equal(t, "u-alice", p.Finish(As(alice)).GetSignedIn().GetUser().GetId())

	typed := &pb.FinishProofRequest{ProofId: "proof-1", Answer: &pb.FinishProofRequest_Password{Password: peopleSecret}}
	Equal(t, "what the app sent", s.finished, []*pb.FinishProofRequest{
		typed, typed, {ProofId: "proof-1", PickUserId: "u-alice"},
	})
}

func TestWhatAProofLedTo(t *testing.T) {
	t.Parallel()
	next := &pb.FinishProofResponse_Next{Next: &pb.ProofStep{AnyOf: []*pb.WayOption{{Way: pb.Way_WAY_PASSKEY}}}}
	for name, c := range map[string]struct {
		answer *pb.FinishProofResponse
		says   string
		// chooses is whether what follows is a choice alone, and wrong what is wrong with it when a token comes too.
		chooses bool
		wrong   string
	}{
		"a session": {peopleSignedIn("u-1"), "a session", false, ""},
		"a use":     {peopleProved(), "a proof", false, ""},
		"a step":    {&pb.FinishProofResponse{Result: next}, "more to prove: ", false, "led to more to prove: "},
		"a free name": {
			&pb.FinishProofResponse{Result: &pb.FinishProofResponse_Unheld{Unheld: &pb.Unheld{}}},
			"a name that is no account's yet", true, "led to a name that is no account's yet, and came with a token",
		},
		"accounts": {
			peoplePicks("u-1", "u-2")(nil), "a choice of 2 accounts", true, "led to a choice of 2 accounts, and came with a token",
		},
		"nothing": {&pb.FinishProofResponse{}, "nothing", false, "a proof with ways.Typed led to nothing, and came with a token"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := postWorld(t)
			assert.True(t, strings.HasPrefix(ledTo(c.answer), c.says), ledTo(c.answer))
			p := &Proof{d: &Device{w: w}, key: Typed{}}
			if c.says == "nothing" {
				peopleFails(t, w, "a proof with ways.Typed was answered, and led to nothing", func() { p.led(c.answer) })
			} else {
				p.led(c.answer)
			}
			assert.Equal(t, c.chooses, p.chooses.Load())

			c.answer.ProofId = tokenStart + "JFUzI1NiJ9.e30.c2lnbmVk"
			if c.wrong == "" {
				p.led(c.answer)
				return
			}
			peopleFails(t, w, c.wrong, func() { p.led(c.answer) })
		})
	}
}

func TestTryFinishesOrIsRefused(t *testing.T) {
	t.Parallel()
	w := New(t, Servers(2))
	begins := func(address string) *Proof {
		who := w.Person(address)
		return who.Device("Laptop").Begin(who.Code(address), pb.ProofUse_PROOF_USE_SIGN_IN)
	}

	t.Run("finished", func(t *testing.T) {
		peopleIn(t, w)
		answer, refused := begins("alice@example.com").Try(MakingAnAccount)
		assert.Nil(t, refused)
		assert.True(t, answer.GetSignedIn().GetNewAccount())
	})
	t.Run("refused", func(t *testing.T) {
		peopleIn(t, w)
		p := begins("bob@example.com")
		peopleMistype(p)
		answer, refused := p.Try(MakingAnAccount)
		assert.Nil(t, answer)
		require.NotNil(t, refused)
		assert.Equal(t, connect.CodeUnauthenticated, refused.Code)
		assert.Equal(t, refusal.CodeWrong, refused.Reason)
	})
	t.Run("two at once on one proof", func(t *testing.T) {
		peopleIn(t, w)
		p := begins("carol@example.com")
		type tried struct {
			answer  *pb.FinishProofResponse
			refused *Refusal
		}
		both := AtOnce(w, 2, func(int) tried {
			answer, refused := p.Try(MakingAnAccount)
			return tried{answer, refused}
		})
		for _, one := range both {
			require.Nil(t, one.refused)
			require.NotEmpty(t, one.answer.GetSignedIn().GetUser().GetId())
		}
		assert.Equal(t, both[0].answer.GetSignedIn().GetUser().GetId(), both[1].answer.GetSignedIn().GetUser().GetId())
	})
}

func TestSignUpMakesOneAccount(t *testing.T) {
	t.Parallel()
	w := New(t)
	alice := w.Person("alice@example.com")
	const there = "signing up with WAY_EMAIL_CODE made no account: there was one already"

	t.Run("by a mailed code", func(t *testing.T) {
		peopleIn(t, w)
		laptop := alice.SignUp()
		assert.NotEmpty(t, alice.ID)
		assert.Equal(t, alice.ID, laptop.Session.GetUser().GetId())
		assert.Equal(t, "Laptop", laptop.Name)
		laptop.Works()
	})
	t.Run("by a number", func(t *testing.T) {
		peopleIn(t, w)
		sam := w.Person(peopleNumber)
		sam.SignUp().Works()
		assert.NotEqual(t, alice.ID, sam.ID)
	})
	t.Run("by a provider", func(t *testing.T) {
		peopleIn(t, w)
		carol := w.Person("carol@example.com")
		laptop := carol.Device("Laptop")
		laptop.SignUp(w.Provider("google").Account("carol@example.com"))
		laptop.Works()
	})
	t.Run("with an account that is there", func(t *testing.T) {
		peopleIn(t, w)
		w.Pass(time.Minute)
		phone := alice.Device("Phone")
		peopleFails(t, w, there, func() { phone.SignUp(alice.Code(alice.Names[0])) })
		assert.Empty(t, phone.Access)
	})
	t.Run("with an address somebody else has", func(t *testing.T) {
		peopleIn(t, w)
		w.Pass(time.Minute)
		peopleFails(t, w, there, func() { w.Person("Alice@Example.com").SignUp() })
	})
	t.Run("without a key", func(t *testing.T) {
		peopleIn(t, w)
		peopleFails(t, w, "nobody signs in without a key", func() { alice.Device("Phone").SignUp() })
	})
}

func TestSignInOpensTheSameAccount(t *testing.T) {
	t.Parallel()
	w := New(t)
	alice, bob, carol := w.Person("alice@example.com"), w.Person("bob@example.com"), w.Person("carol@example.com")
	alice.SignUp()
	bob.SignUp()
	app := carol.SignUp().MakeAuthenticator()

	t.Run("by one key", func(t *testing.T) {
		peopleIn(t, w)
		w.Pass(time.Minute)
		phone := alice.Device("Phone")
		session := phone.SignIn(alice.Code(alice.Names[0]))
		assert.Equal(t, alice.ID, session.GetUser().GetId())
		assert.False(t, session.GetNewAccount())
		phone.Works()
	})
	t.Run("in two steps", func(t *testing.T) {
		peopleIn(t, w)
		phone := carol.Device("Phone")
		phone.SignIn(carol.Code(carol.Names[0]), app)
		phone.Works()
		assert.Contains(t, phone.proved, pb.Way_WAY_EMAIL_CODE)
		assert.Contains(t, phone.proved, pb.Way_WAY_AUTHENTICATOR)
	})
	t.Run("with a step left", func(t *testing.T) {
		peopleIn(t, w)
		w.Pass(time.Minute)
		peopleFails(t, w, "signing in with WAY_EMAIL_CODE led to more to prove: ", func() {
			carol.Device("Tablet").SignIn(carol.Code(carol.Names[0]))
		})
	})
	t.Run("another person's account", func(t *testing.T) {
		peopleIn(t, w)
		tablet := alice.Device("Tablet")
		peopleFails(t, w, "signing in with WAY_EMAIL_CODE opened the account "+bob.ID+", and this person's is "+alice.ID, func() {
			tablet.SignIn(bob.Code(bob.Names[0]))
		})
		assert.Empty(t, tablet.Access)
	})
	t.Run("a key nobody asked for", func(t *testing.T) {
		peopleIn(t, w)
		w.Pass(time.Minute)
		peopleFails(t, w, "signing in with WAY_EMAIL_CODE, WAY_RECOVERY_CODE took no WAY_RECOVERY_CODE", func() {
			alice.Device("Tablet").SignIn(alice.Code(alice.Names[0]), RecoveryCode("ABCDEFGH23"))
		})
	})
	t.Run("a name nobody has", func(t *testing.T) {
		peopleIn(t, w)
		eve := w.Person("eve@example.com")
		peopleFails(t, w, "signing in with WAY_EMAIL_CODE made an account, and must find one", func() {
			eve.Device("Phone").SignIn(eve.Code(eve.Names[0]))
		})
	})
	t.Run("refused", func(t *testing.T) {
		peopleIn(t, w)
		peopleFails(t, w, "signing in with WAY_PASSWORD was refused: unauthenticated", func() {
			alice.Device("Phone").SignIn(Password{Name: alice.Names[0], Secret: peopleSecret})
		})
	})
}

func TestSignInPicksTheHumansAccount(t *testing.T) {
	t.Parallel()
	w, s := peopleStandIn(t)
	s.leads = peoplePicks("u-bob", "u-alice")
	alice := w.Person(keysAddress)
	alice.ID = "u-alice"
	phone := alice.Device("Phone")
	phone.SignIn(Password{Name: keysAddress, Secret: peopleSecret})
	assert.Equal(t, "access-of-u-alice", phone.Access)
	require.Len(t, s.finished, 2)
	Equal(t, "the choice", s.finished[1], &pb.FinishProofRequest{ProofId: "proof-1", PickUserId: "u-alice"})
}

func TestCannotSignInOpensNothing(t *testing.T) {
	t.Parallel()
	w := New(t)
	alice, carol := w.Person("alice@example.com"), w.Person("carol@example.com")
	laptop := alice.SignUp()
	carol.SignUp().MakeAuthenticator()
	w.Pass(time.Minute)
	// Alice has no password, and nobody has this recovery code.
	wrong, unknown := Password{Name: alice.Names[0], Secret: peopleSecret}, RecoveryCode("AAAAAAAAAA")

	t.Run("refused at once", func(t *testing.T) {
		peopleIn(t, w)
		phone := alice.Device("Phone")
		refused := phone.CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, wrong)
		assert.NotEmpty(t, refused.Says)
		assert.Nil(t, phone.Session)
		assert.Empty(t, phone.Access)
	})
	t.Run("on a device that is signed in", func(t *testing.T) {
		peopleIn(t, w)
		access, session := laptop.Access, laptop.Session
		laptop.CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, wrong)
		assert.Equal(t, access, laptop.Access)
		assert.Same(t, session, laptop.Session)
		laptop.Works()
	})
	t.Run("refused at the second key", func(t *testing.T) {
		peopleIn(t, w)
		phone := carol.Device("Phone")
		phone.CannotSignIn(connect.CodeUnauthenticated, refusal.CodeWrong, carol.Code(carol.Names[0]), unknown)
		assert.Empty(t, phone.Access)
	})
	t.Run("refused before the last key", func(t *testing.T) {
		peopleIn(t, w)
		peopleFails(t, w, "signing in with WAY_PASSWORD, WAY_RECOVERY_CODE was refused before it came to WAY_RECOVERY_CODE", func() {
			alice.Device("Phone").CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, wrong, unknown)
		})
	})
	t.Run("refused for another reason", func(t *testing.T) {
		peopleIn(t, w)
		peopleFails(t, w, "was refused with unauthenticated (password_answer_wrong), and must be with unauthenticated (code_wrong)", func() {
			alice.Device("Phone").CannotSignIn(connect.CodeUnauthenticated, refusal.CodeWrong, wrong)
		})
	})
	t.Run("signed in", func(t *testing.T) {
		peopleIn(t, w)
		phone := alice.Device("Phone")
		peopleFails(t, w, "signing in with WAY_EMAIL_CODE must be refused with unauthenticated (code_wrong), and led to a session", func() {
			phone.CannotSignIn(connect.CodeUnauthenticated, refusal.CodeWrong, alice.Code(alice.Names[0]))
		})
		assert.Empty(t, phone.Access)
	})
	t.Run("asked for more", func(t *testing.T) {
		peopleIn(t, w)
		w.Pass(time.Minute)
		peopleFails(t, w, "must be refused with unauthenticated (code_wrong), and led to more to prove: ", func() {
			carol.Device("Phone").CannotSignIn(connect.CodeUnauthenticated, refusal.CodeWrong, carol.Code(carol.Names[0]))
		})
	})
}

func TestProveAddsToTheSession(t *testing.T) {
	t.Parallel()
	w := New(t)
	alice, bob := w.Person("alice@example.com"), w.Person("bob@example.com")
	laptop := alice.SignUp()
	passkey := laptop.MakePasskey("Laptop")
	bobs := bob.SignUp().MakePasskey("Phone")

	t.Run("a passkey, and the same one again", func(t *testing.T) {
		peopleIn(t, w)
		session, refresh := peopleSession(t, laptop), laptop.Refresh
		for range 2 {
			w.Pass(time.Second)
			require.NotNil(t, laptop.Prove(passkey))
			assert.Equal(t, w.Clock.Now(), laptop.proved[pb.Way_WAY_PASSKEY])
		}
		assert.Equal(t, refresh, laptop.Refresh)
		assert.Equal(t, session, peopleSession(t, laptop))
		laptop.Works()
	})
	t.Run("a passkey of somebody else", func(t *testing.T) {
		peopleIn(t, w)
		peopleFails(t, w, "1 passkeys may sign, and this one is not among them", func() { laptop.Prove(bobs) })
	})
	t.Run("an address of somebody else", func(t *testing.T) {
		peopleIn(t, w)
		w.Pass(time.Minute)
		peopleFails(t, w, "StartProofRequest was refused: failed_precondition", func() { laptop.Prove(bob.Code(bob.Names[0])) })
	})
}

func TestAProofIsOfTheUseItWasBegunFor(t *testing.T) {
	t.Parallel()
	key := Password{Name: keysAddress, Secret: peopleSecret}
	signsIn := func(*pb.FinishProofRequest) *pb.FinishProofResponse { return peopleSignedIn("u-1") }
	for name, c := range map[string]struct {
		leads func(*pb.FinishProofRequest) *pb.FinishProofResponse
		do    func(d *Device)
		says  string
	}{
		"a session instead of one more proof in it": {
			signsIn, func(d *Device) { d.Prove(key) }, "proving WAY_PASSWORD to a session led to a session",
		},
		"a session instead of a proof for one call": {
			signsIn, func(d *Device) { d.Shown(key) }, "proving WAY_PASSWORD for one call led to a session",
		},
		"another proof": {
			func(*pb.FinishProofRequest) *pb.FinishProofResponse {
				answer := peopleProved()
				answer.ProofId = "proof-9"
				return answer
			},
			func(d *Device) { d.Shown(key) }, "proving WAY_PASSWORD for one call answered for another proof",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, s := peopleStandIn(t)
			s.leads = c.leads
			d := w.Person(keysAddress).Device("Laptop")
			d.holds("access-1", "refresh-1")
			peopleFails(t, w, c.says, func() { c.do(d) })
			assert.Equal(t, "access-1", d.Access)
		})
	}
}

func TestShownServesOneCall(t *testing.T) {
	t.Parallel()
	w := New(t)
	alice, bob := w.Person("alice@example.com", "alice@acme.example"), w.Person("bob@example.com")
	laptop := alice.SignUp()
	bob.SignUp()
	adds := func(proof string) *pb.AddIdentifierRequest {
		return &pb.AddIdentifierRequest{ProofId: proof, Use: pb.IdentifierUse_IDENTIFIER_USE_SIGN_IN}
	}

	t.Run("an address nobody has", func(t *testing.T) {
		peopleIn(t, w)
		access := laptop.Access
		added := Do(w, laptop.AddIdentifier, adds(laptop.Shown(alice.Code("alice@acme.example")))).GetIdentifier()
		assert.Equal(t, "alice@acme.example", added.GetValue())
		assert.Equal(t, access, laptop.Access)
	})
	t.Run("an address somebody holds", func(t *testing.T) {
		peopleIn(t, w)
		w.Pass(time.Minute)
		alice.NowReads(bob.Names[0])
		proof := laptop.Shown(alice.Code(bob.Names[0]))
		refused := Refused(w, laptop.AddIdentifier, adds(proof), connect.CodeAlreadyExists, refusal.IdentifierHeld)
		assert.IsType(t, &pb.IdentifierHeldDetails{}, refused.Detail)
	})
	t.Run("a key of their own", func(t *testing.T) {
		peopleIn(t, w)
		assert.NotEmpty(t, laptop.Shown(laptop.MakePasskey("Laptop")))
	})
}

func TestAddGivesOneMoreName(t *testing.T) {
	t.Parallel()
	w := New(t)
	alice := w.Person("alice@example.com", "alice@acme.example", peopleNumber)
	laptop := alice.SignUp()
	var address *pb.Identifier

	t.Run("an address", func(t *testing.T) {
		peopleIn(t, w)
		address = laptop.Add(alice.Code("alice@acme.example"))
		assert.Equal(t, pb.IdentifierKind_IDENTIFIER_KIND_EMAIL, address.GetKind())
		assert.Equal(t, "alice@acme.example", address.GetValue())
		assert.False(t, address.GetMain())
	})
	t.Run("a number", func(t *testing.T) {
		peopleIn(t, w)
		number := laptop.Add(alice.Code(peopleNumber))
		assert.Equal(t, pb.IdentifierKind_IDENTIFIER_KIND_PHONE, number.GetKind())
		assert.Equal(t, peopleNumber, number.GetValue())
	})
	t.Run("an account at a provider", func(t *testing.T) {
		peopleIn(t, w)
		account := laptop.Add(w.Provider("google").Account("alice@fay.example"))
		assert.Equal(t, pb.IdentifierKind_IDENTIFIER_KIND_PROVIDER, account.GetKind())
		assert.Equal(t, "google", account.GetProvider())
	})
	t.Run("one they have", func(t *testing.T) {
		peopleIn(t, w)
		w.Pass(time.Minute)
		assert.Equal(t, address.GetId(), laptop.Add(alice.Code("alice@acme.example")).GetId())
	})
}

func TestAddWantsTheNameOnTheList(t *testing.T) {
	t.Parallel()
	email := pb.IdentifierKind_IDENTIFIER_KIND_EMAIL
	added := &pb.Identifier{Id: "i-1", Kind: email, Value: keysAddress}
	for name, c := range map[string]struct {
		listed []*pb.Identifier
		times  string
	}{
		"nothing": {nil, "0"},
		"an account at a provider alone": {
			[]*pb.Identifier{{Kind: pb.IdentifierKind_IDENTIFIER_KIND_PROVIDER, Provider: "google", Value: keysAddress}}, "0",
		},
		"it twice": {[]*pb.Identifier{added, {Id: "i-2", Kind: email, Value: "Alice@Acme.example"}}, "2"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, s := peopleStandIn(t)
			s.leads = func(*pb.FinishProofRequest) *pb.FinishProofResponse { return peopleProved() }
			s.added, s.identifiers = added, c.listed
			laptop := w.Person(keysAddress).Device("Laptop")
			peopleFails(t, w, "the account has alice@acme.example "+c.times+" times, and must have it once", func() {
				laptop.Add(Password{Name: keysAddress, Secret: peopleSecret})
			})
		})
	}
}

func TestHasFindsAnIdentifier(t *testing.T) {
	t.Parallel()
	w := New(t)
	alice := w.Person("alice@example.com", "alice@acme.example")
	laptop := alice.SignUp()

	t.Run("one", func(t *testing.T) {
		peopleIn(t, w)
		found := laptop.Has("Alice@Example.com")
		require.NotNil(t, found)
		assert.Equal(t, pb.IdentifierKind_IDENTIFIER_KIND_EMAIL, found.GetKind())
		assert.Nil(t, found.GetTakenBackAt())
	})
	t.Run("none", func(t *testing.T) {
		peopleIn(t, w)
		assert.Nil(t, laptop.Has("bob@example.com"))
	})
	t.Run("an account at a provider by its address", func(t *testing.T) {
		peopleIn(t, w)
		account := w.Provider("google").Account("alice@fay.example")
		account.Verified = false // So the address is no name of the account by itself.
		laptop.Add(account)
		found := laptop.Has("alice@fay.example")
		require.NotNil(t, found)
		assert.Equal(t, pb.IdentifierKind_IDENTIFIER_KIND_PROVIDER, found.GetKind())
	})
	t.Run("one that was taken back", func(t *testing.T) {
		peopleIn(t, w)
		acme := w.Company("Acme", w.Person("owner@acme.example"), "acme.example")
		laptop.Add(alice.Code("alice@acme.example"))
		admin := acme.Admin()
		Do(w, admin.TakeBackAddress, &pb.TakeBackAddressRequest{
			TenantId: acme.ID, Address: "alice@acme.example", ClientRequestId: "take-back-1",
		})
		found := laptop.Has("alice@acme.example")
		require.NotNil(t, found)
		assert.NotNil(t, found.GetTakenBackAt())
	})
}

func TestHasTellsANameFromAnAccount(t *testing.T) {
	t.Parallel()
	w, s := peopleStandIn(t)
	laptop := w.Person(keysAddress).Device("Laptop")
	name := &pb.Identifier{Id: "i-1", Kind: pb.IdentifierKind_IDENTIFIER_KIND_EMAIL, Value: keysAddress}
	google := &pb.Identifier{Id: "i-2", Kind: pb.IdentifierKind_IDENTIFIER_KIND_PROVIDER, Provider: "google", Value: keysAddress}
	apple := &pb.Identifier{Id: "i-3", Kind: pb.IdentifierKind_IDENTIFIER_KIND_PROVIDER, Provider: "apple", Value: keysAddress}

	s.identifiers = []*pb.Identifier{google, apple, name}
	assert.Equal(t, "i-1", laptop.Has(keysAddress).GetId())
	s.identifiers = []*pb.Identifier{google}
	assert.Equal(t, "i-2", laptop.Has(keysAddress).GetId())
	for what, twice := range map[string][]*pb.Identifier{"two names": {name, name}, "two accounts": {google, apple}} {
		t.Run(what, func(t *testing.T) {
			s.identifiers = twice
			peopleFails(t, w, "the account has alice@acme.example 2 times", func() { laptop.Has(keysAddress) })
		})
	}
}

func TestWorksRenewsTheSession(t *testing.T) {
	t.Parallel()
	w := New(t)
	laptop := w.Person("alice@example.com").SignUp()

	t.Run("open", func(t *testing.T) {
		peopleIn(t, w)
		access, refresh := laptop.Access, laptop.Refresh
		w.Pass(time.Second) // Two tokens of one second are the same.
		laptop.Works()
		assert.NotEqual(t, access, laptop.Access)
		assert.NotEqual(t, refresh, laptop.Refresh)
	})
	t.Run("after its access token ran out", func(t *testing.T) {
		peopleIn(t, w)
		w.Pass(time.Hour)
		laptop.Works()
	})
	t.Run("ended", func(t *testing.T) {
		peopleIn(t, w)
		laptop.SignOut()
		peopleFails(t, w, "RefreshTokenRequest was refused: unauthenticated", laptop.Works)
	})
	t.Run("of another account", func(t *testing.T) {
		t.Parallel()
		w, s := peopleStandIn(t)
		s.who = "u-bob"
		phone := w.Person(keysAddress).Device("Phone")
		phone.Person.ID = "u-alice"
		phone.holds("access-1", "refresh-1")
		peopleFails(t, w, `the session on "Phone" shows the account u-bob, and it is u-alice that signed in`, phone.Works)
	})
}

func TestOverMeansNothingOpensIt(t *testing.T) {
	t.Parallel()
	w := New(t)
	alice := w.Person("alice@example.com")
	laptop := alice.SignUp()
	const why = "signed_out"

	t.Run("still open", func(t *testing.T) {
		peopleIn(t, w)
		peopleFails(t, w, `the session on "Laptop" must be over, and its token still passes`, func() { laptop.Over(why) })
	})
	t.Run("ended for a reason", func(t *testing.T) {
		peopleIn(t, w)
		laptop.SignOut()
		laptop.Over(why)
		laptop.Over(why)
	})
	t.Run("ended for another", func(t *testing.T) {
		peopleIn(t, w)
		peopleFails(t, w, `the session on "Laptop" must have ended for "expired", and the log does not say so`, func() {
			laptop.Over("expired")
		})
	})
	t.Run("a refresh token somebody made up", func(t *testing.T) {
		peopleIn(t, w)
		phone := alice.Device("Phone")
		phone.Refresh = randomHex(32)
		before := phone.endedFor(why)
		peopleFails(t, w, "RefreshTokenRequest was refused with unauthenticated (refresh_token_invalid)", func() { phone.Over(why) })
		assert.Equal(t, before, phone.endedFor(why))
	})
}

func TestOpensListsEveryCompany(t *testing.T) {
	t.Parallel()
	w := New(t)
	alice := w.Person("alice@example.com", "alice@acme.example", "alice@beta.example")
	laptop := alice.SignUp()
	acme := w.Company("Acme", w.Person("owner@acme.example"), "acme.example")
	beta := w.Company("Beta", w.Person("owner@beta.example"), "beta.example")

	t.Run("none", func(t *testing.T) {
		peopleIn(t, w)
		assert.Empty(t, laptop.Opens())
	})
	t.Run("two, one of them closed", func(t *testing.T) {
		peopleIn(t, w)
		for _, c := range []*Company{acme, beta} {
			laptop.Add(alice.Code("alice@" + c.Domains[0]))
			laptop.Join(c)
		}
		acme.Admin().SetRule(Members(Ways(pb.Way_WAY_PASSKEY)))
		opens := laptop.Opens()
		require.Len(t, opens, 2)
		Asks(t, opens[acme.ID].GetSteps(), pb.Way_WAY_PASSKEY)
		require.Contains(t, opens, beta.ID)
		assert.Empty(t, opens[beta.ID].GetSteps())
	})
	t.Run("one they left", func(t *testing.T) {
		peopleIn(t, w)
		visit := laptop.Enter(beta)
		Do(w, visit.RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: beta.ID, UserId: alice.ID})
		assert.Equal(t, []string{acme.ID}, slices.Collect(maps.Keys(laptop.Opens())))
	})
	t.Run("one twice", func(t *testing.T) {
		t.Parallel()
		w, s := peopleStandIn(t)
		s.tenants = []*pb.UserTenant{{TenantId: "t-1"}, {TenantId: "t-2"}, {TenantId: "t-1"}}
		phone := w.Person(keysAddress).Device("Phone")
		peopleFails(t, w, "a session's list has the company t-1 twice", func() { phone.Opens() })
	})
}

func TestMakePasskeyGivesAKeyThatSignsIn(t *testing.T) {
	t.Parallel()
	w := New(t)
	alice := w.Person("alice@example.com")
	laptop := alice.SignUp()

	t.Run("made and used", func(t *testing.T) {
		peopleIn(t, w)
		passkey := laptop.MakePasskey("Laptop")
		phone := alice.Device("Phone")
		phone.SignIn(passkey)
		phone.Works()
		newest, has := newestKey[*Passkey](alice)
		assert.True(t, has)
		assert.Same(t, passkey, newest)
	})
	t.Run("in a session that is not recent", func(t *testing.T) {
		peopleIn(t, w)
		w.Pass(peopleLate)
		laptop.Renew()
		peopleFails(t, w, "BeginPasskeyRegistrationRequest was refused: failed_precondition", func() { laptop.MakePasskey("Phone") })
		assert.Len(t, alice.keys, 1)
	})
}

func TestMakeAuthenticatorShowsTheProductsName(t *testing.T) {
	t.Parallel()
	w := New(t)
	alice := w.Person("alice@example.com")
	var app *Authenticator

	t.Run("made and used", func(t *testing.T) {
		peopleIn(t, w)
		app = alice.SignUp().MakeAuthenticator()
		assert.Equal(t, "Harbour:alice@example.com", app.Label)
		w.Pass(time.Minute)
		alice.Device("Phone").SignIn(alice.Code(alice.Names[0]), app)
	})
	t.Run("with ten recovery codes", func(t *testing.T) {
		peopleIn(t, w)
		require.NotNil(t, app)
		different := map[string]bool{}
		for _, code := range app.Recovery {
			different[code] = true
		}
		assert.Len(t, different, recoveryCodeCount)
		w.Pass(time.Minute)
		alice.Device("Tablet").SignIn(alice.Code(alice.Names[0]), RecoveryCode(app.Recovery[0]))
	})
	t.Run("a wrong first code", func(t *testing.T) {
		peopleIn(t, w)
		bob := w.Person("bob@example.com")
		laptop := bob.SignUp()
		scanned := laptop.scans(Do(w, laptop.BeginTotpSetup, &pb.BeginTotpSetupRequest{}).GetQrCodeUri())
		Refused(w, laptop.VerifyTotpSetup, &pb.VerifyTotpSetupRequest{Code: peopleNotShown(t, scanned)},
			connect.CodeInvalidArgument, refusal.AuthenticatorCodeInvalid)
		w.Pass(time.Minute)
		bob.Device("Phone").SignIn(bob.Code(bob.Names[0]))
	})
}

func TestScansReadsThePictureOfAnAuthenticator(t *testing.T) {
	t.Parallel()
	w := postWorld(t)
	laptop := w.Person(keysAddress).Device("Laptop")
	app := laptop.scans("otpauth://totp/Harbour:alice@acme.example?secret=" + keysSecret + "&issuer=Harbour")
	assert.Equal(t, keysSecret, app.Secret)
	assert.Equal(t, "Harbour:alice@acme.example", app.Label)

	for name, c := range map[string]struct{ picture, says string }{
		"no address": {"otpauth://totp/%zz?secret=" + keysSecret, "the picture of an authenticator holds no address"},
		"a page": {
			"https://harbour.example/totp?secret=" + keysSecret,
			"the picture of an authenticator is for https://harbour.example, and no app reads that",
		},
		"codes that count": {
			"otpauth://hotp/Harbour:alice@acme.example?secret=" + keysSecret + "&issuer=Harbour",
			"the picture of an authenticator is for otpauth://hotp, and no app reads that",
		},
		"another product": {
			"otpauth://totp/Beta:alice@acme.example?secret=" + keysSecret + "&issuer=Beta",
			`an app lists the authenticator as "Beta:alice@acme.example" of "Beta", and it is an account of Harbour`,
		},
		"another issuer": {
			"otpauth://totp/Harbour:alice@acme.example?secret=" + keysSecret + "&issuer=Beta",
			`an app lists the authenticator as "Harbour:alice@acme.example" of "Beta"`,
		},
		"nobody's": {
			"otpauth://totp/Harbour?secret=" + keysSecret + "&issuer=Harbour", `an app lists the authenticator as "Harbour" of "Harbour"`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			own := productFails(t, w, func() { laptop.scans(c.picture) })
			assert.Contains(t, own.told(), c.says)
			assert.NotContains(t, own.told(), keysSecret, "the secret is in the output of the test")
		})
	}
}

func TestSetPasswordGivesAKeyThatSignsIn(t *testing.T) {
	t.Parallel()
	w := New(t)
	alice, bob := w.Person(peopleNumber, "alice@example.com"), w.Person("bob@example.com")
	laptop := alice.Device("Laptop")
	laptop.SignUp(alice.Code("alice@example.com"))
	first := Password{Name: "alice@example.com", Secret: peopleSecret}

	t.Run("the first one", func(t *testing.T) {
		peopleIn(t, w)
		phone := alice.Device("Phone")
		assert.Equal(t, first, laptop.SetPassword(peopleSecret))
		phone.SignIn(first)
		phone.Works()
		laptop.Works()
	})
	t.Run("a change", func(t *testing.T) {
		peopleIn(t, w)
		key := laptop.SetPassword("Other-Horse-10")
		alice.Device("Phone").CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, first)
		alice.Device("Phone").SignIn(key)
		laptop.Works()
	})
	t.Run("a change to one that is too short", func(t *testing.T) {
		peopleIn(t, w)
		peopleFails(t, w, "ChangePasswordRequest was refused: invalid_argument", func() { laptop.SetPassword("Ab-1") })
		laptop.Works()
	})
	t.Run("a first one that is too short", func(t *testing.T) {
		peopleIn(t, w)
		phone := bob.SignUp()
		peopleFails(t, w, "ConfirmPasswordResetRequest was refused: invalid_argument", func() { phone.SetPassword("Ab-1") })
		phone.Works()
	})
	t.Run("with an authenticator", func(t *testing.T) {
		peopleIn(t, w)
		carol := w.Person("carol@example.com")
		tablet := carol.SignUp()
		app := tablet.MakeAuthenticator()
		key := tablet.SetPassword(peopleSecret)
		carol.Device("Phone").SignIn(key, app)
	})
	t.Run("without an address", func(t *testing.T) {
		t.Parallel()
		w := postWorld(t)
		sam := w.Person(peopleNumber).Device("Phone")
		peopleFails(t, w, "a password goes with an address, and this person has only [+447700900123]", func() {
			sam.SetPassword(peopleSecret)
		})
	})
}

func TestRecentlyProvesOnlyWhenItMust(t *testing.T) {
	t.Parallel()
	w := New(t)
	alice := w.Person("alice@example.com")
	laptop := alice.SignUp()
	fresh := func(t *testing.T, d *Device) {
		t.Helper()
		first, second := d.stale(recentLeast)
		assert.False(t, first, "the first step is too old")
		assert.False(t, second, "the authenticator is too old")
	}

	t.Run("still recent", func(t *testing.T) {
		peopleIn(t, w)
		refresh := laptop.Refresh
		laptop.Recently()
		w.Pass(10 * time.Minute)
		laptop.Recently()
		assert.Equal(t, refresh, laptop.Refresh)
		assert.Len(t, w.Post.To(alice.Names[0]), 1, "another code was asked for")
	})
	t.Run("a minute too old", func(t *testing.T) {
		peopleIn(t, w)
		w.Pass(6 * time.Minute)
		laptop.Recently()
		fresh(t, laptop)
		assert.Len(t, w.Post.To(alice.Names[0]), 2)
		laptop.MakePasskey("Laptop")
	})
	t.Run("with a passkey", func(t *testing.T) {
		peopleIn(t, w)
		w.Pass(peopleLate)
		laptop.Recently()
		assert.Equal(t, w.Clock.Now(), laptop.proved[pb.Way_WAY_PASSKEY])
		laptop.MakeAuthenticator()
	})
	t.Run("with an authenticator", func(t *testing.T) {
		peopleIn(t, w)
		bob := w.Person("bob@example.com")
		phone := bob.SignUp()
		phone.MakeAuthenticator()
		w.Pass(peopleLate)
		phone.Recently()
		fresh(t, phone)
		phone.MakePasskey("Phone")
	})
	t.Run("without a key", func(t *testing.T) {
		peopleIn(t, w)
		carol := w.Person("carol@example.com")
		tablet := carol.SignUp()
		carol.NoLongerReads("carol@example.com")
		w.Pass(peopleLate)
		peopleFails(t, w, "somebody who reads [] has no key to prove", tablet.Recently)
	})
}

func TestStaleGoesByWhenEachWayWasProved(t *testing.T) {
	t.Parallel()
	w := postWorld(t)
	now := w.Clock.Now()
	password, passkey, app := Password{Name: keysAddress, Secret: peopleSecret}, &Passkey{}, &Authenticator{}
	for name, c := range map[string]struct {
		keys          []Key
		proved        map[pb.Way]time.Time
		first, second bool
	}{
		"nothing proved":        {nil, nil, true, false},
		"a code, just now":      {nil, map[pb.Way]time.Time{pb.Way_WAY_EMAIL_CODE: now}, false, false},
		"a text, a minute ago":  {nil, map[pb.Way]time.Time{pb.Way_WAY_PHONE_CODE: now.Add(-time.Minute)}, false, false},
		"a text, longer ago":    {nil, map[pb.Way]time.Time{pb.Way_WAY_PHONE_CODE: now.Add(-time.Minute - 1)}, true, false},
		"a company's sign-in":   {nil, map[pb.Way]time.Time{pb.Way_WAY_COMPANY: now}, true, false},
		"a password, just now":  {[]Key{password}, map[pb.Way]time.Time{pb.Way_WAY_PASSWORD: now}, false, false},
		"a passkey, just now":   {[]Key{app, passkey}, map[pb.Way]time.Time{pb.Way_WAY_PASSKEY: now}, false, false},
		"a passkey never used":  {[]Key{passkey}, map[pb.Way]time.Time{pb.Way_WAY_EMAIL_CODE: now}, true, false},
		"half of two steps":     {[]Key{password, app}, map[pb.Way]time.Time{pb.Way_WAY_PASSWORD: now}, false, true},
		"the other half of two": {[]Key{password, app}, map[pb.Way]time.Time{pb.Way_WAY_AUTHENTICATOR: now}, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := &Device{w: w, Person: &Person{w: w, keys: c.keys}, proved: c.proved}
			first, second := d.stale(time.Minute)
			assert.Equal(t, c.first, first, "the first step")
			assert.Equal(t, c.second, second, "the authenticator")
		})
	}
}

func TestRecentTimeIsTheProducts(t *testing.T) {
	t.Parallel()
	w := New(t)
	laptop := w.Person("alice@example.com").Device("Laptop")
	assert.Equal(t, 15*time.Minute, laptop.recentTime())
	w.Product.SetSetting("ways.times.recent_seconds", 120)
	assert.Equal(t, 2*time.Minute, laptop.recentTime())
	assert.Equal(t, recentLeast, w.Product.Owner.recentTime())
}

func TestTheFirstStepIsTheStrongestKey(t *testing.T) {
	t.Parallel()
	signs := pb.IdentifierUse_IDENTIFIER_USE_SIGN_IN
	email := pb.IdentifierKind_IDENTIFIER_KIND_EMAIL
	own := &pb.Identifier{Kind: email, Use: signs, Value: "Alice@example.com"}
	works := &pb.Identifier{Kind: email, Use: signs, Value: "alice@acme.example", UnderTenantId: "t-1"}
	made := &pb.Identifier{Kind: email, Use: signs, Value: "alice@acme.example", TenantId: "t-1"}
	number := &pb.Identifier{Kind: pb.IdentifierKind_IDENTIFIER_KIND_PHONE, Use: signs, Value: peopleNumber}
	reads := []string{"alice@acme.example", "alice@example.com", peopleNumber}
	password, passkey := Password{Name: "alice@example.com", Secret: peopleSecret}, &Passkey{}
	atGoogle := (&Provider{Name: "google"}).Account("alice@example.com")

	for name, c := range map[string]struct {
		keys  []Key
		held  []*pb.Identifier
		reads []string
		// want is the name a code goes to, or else the way.
		want string
	}{
		"a passkey":                      {[]Key{passkey, password, atGoogle}, []*pb.Identifier{own}, reads, "WAY_PASSKEY"},
		"a password":                     {[]Key{password, atGoogle}, []*pb.Identifier{own}, reads, "WAY_PASSWORD"},
		"their own address":              {[]Key{atGoogle}, []*pb.Identifier{works, own, number}, reads, "alice@example.com"},
		"their own number":               {nil, []*pb.Identifier{made, number}, reads, peopleNumber},
		"an address at a company":        {[]Key{atGoogle}, []*pb.Identifier{works}, reads, "alice@acme.example"},
		"an address a company made":      {nil, []*pb.Identifier{made}, reads, "alice@acme.example"},
		"an account at a provider":       {[]Key{atGoogle}, nil, reads, "WAY_PROVIDER"},
		"an address they no longer read": {[]Key{atGoogle}, []*pb.Identifier{own}, []string{peopleNumber}, "WAY_PROVIDER"},
		"names that sign in no more": {
			[]Key{atGoogle},
			[]*pb.Identifier{
				{Kind: email, Use: signs, Value: "alice@acme.example", TakenBackAt: timestamppb.New(time.Unix(1, 0))},
				{Kind: email, Use: pb.IdentifierUse_IDENTIFIER_USE_RECOVERY, Value: "alice@example.com"},
				{Kind: email, Use: signs, Value: "alice@example.com", Offered: true},
				{Kind: pb.IdentifierKind_IDENTIFIER_KIND_PHONE, Use: signs, Value: peopleNumber, Suspended: true},
				{Kind: pb.IdentifierKind_IDENTIFIER_KIND_PROVIDER, Use: signs, Value: "alice@example.com"},
			},
			reads, "WAY_PROVIDER",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, s := peopleStandIn(t)
			s.identifiers = c.held
			alice := w.Person(c.reads...)
			alice.keys = c.keys
			key := alice.Device("Laptop").firstStep()
			got := key.Way().String()
			if sent, is := key.(*code); is {
				got = sent.name
			}
			assert.Equal(t, c.want, got)
		})
	}
}

func TestRenewRotatesTheToken(t *testing.T) {
	t.Parallel()
	t.Run("the old one, sent once more too late, ends the session", func(t *testing.T) {
		t.Parallel()
		w := New(t)
		laptop := w.Person("alice@example.com").SignUp()
		session, access, old := peopleSession(t, laptop), laptop.Access, laptop.Refresh
		w.Pass(time.Second) // Two tokens of the same second say the same.
		laptop.Renew()
		assert.NotEqual(t, access, laptop.Access)
		assert.NotEqual(t, old, laptop.Refresh)
		assert.Equal(t, session, peopleSession(t, laptop))
		laptop.Renew()

		w.Pass(attackSignReplay + time.Second)
		Refused(w, laptop.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: old}, connect.CodeUnauthenticated, refusal.RefreshTokenReplay)
		laptop.Over("renewal_reused")
	})
	t.Run("one that stays the same", func(t *testing.T) {
		t.Parallel()
		w, s := peopleStandIn(t)
		s.keeps = true
		phone := w.Person(keysAddress).Device("Phone")
		phone.holds("access-1", "refresh-1")
		peopleFails(t, w, `the session on "Phone" was renewed and kept its refresh token`, phone.Renew)
	})
}
