//go:build e2e || load

package ways

import (
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap/zapcore"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/refusal"
)

// raceWidth is how many of many things are done at the same moment, so that a crowd is ready soon and no call waits
// long for a connection of the service.
const raceWidth = 40

// raceRoom lifts what a host allows one network or one company in a while, for a test whose few hands do what many
// people do elsewhere. No limit on guessing is among them.
func raceRoom() Option {
	return Host(func(c *identityserver.Config) {
		const plenty = 1_000_000
		for _, limit := range []*int{
			&c.RateLimitSignupPerIP, &c.RateLimitLoginPerIP, &c.RateLimitVerifyPerIP, &c.RateLimitPasswordlessPerIP,
			&c.RateLimitInvitationPerIP, &c.RateLimitDomainPerIP, &c.RateLimitDirectoryPerIP, &c.RateLimitSCIMPerIP,
			&c.RateLimitNonHumanIdentityPerIP, &c.RateLimitManagedAddressCheckPerTenant,
			&c.OIDCProviderPerIP, &c.OIDCProviderTokenPerIP,
		} {
			*limit = plenty
		}
		c.TenantInvitationMaxPerTenant, c.TenantInvitationMaxPerInviter = 100_000, 100_000
		c.TenantDomainAttemptsMaxPerTenant = 10_000
	})
}

// raceOnly sends every call, and the work that is due, to these services alone from now on.
func raceOnly(w *World, nodes ...*Node) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.nodes = nodes
}

// raceServer starts one more service of a World, with something changed that a host cannot set. It takes no call until
// raceOnly names it.
func raceServer(w *World, change func(*identityserver.Options)) *Node {
	w.T.Helper()
	options := w.options()
	change(&options)
	server, err := identityserver.New(w.T.Context(), options)
	if err != nil {
		w.T.Fatalf("building the service: %v", err)
	}
	n := &Node{w: w, server: server, http: httptest.NewUnstartedServer(server.Handler())}
	n.http.EnableHTTP2 = true
	n.http.StartTLS()
	w.T.Cleanup(n.end)
	if err := server.Start(w.T.Context()); err != nil {
		w.T.Fatalf("starting the service: %v", err)
	}
	return n
}

// raceSought is how many of a crowd have their secrets looked for in all that was written. Each one is looked for in
// every row and line there is, so all of them would take longer than the test, and what is done with one is done with
// each.
const raceSought = 5

// raceSecret registers a secret of number i of a crowd, if it is one that is looked for.
func raceSecret(w *World, i int, from, text string) {
	if i < raceSought {
		w.secret(from, text)
	}
}

// raceNames are n names on a domain, each with its number.
func raceNames(who, domain string, n int) []string {
	names := make([]string, n)
	for i := range names {
		names[i] = who + "-" + strconv.Itoa(i) + "@" + domain
	}
	return names
}

// raceWords is what a call was told, for the message of a test.
func raceWords(r *Refusal) string {
	switch {
	case r == nil:
		return "yes"
	case r.Reason == "":
		return r.Code.String() + " with no reason: " + r.Says
	default:
		return r.Code.String() + " " + string(r.Reason) + ": " + r.Says
	}
}

// raceIs says whether a call was refused with this code and one of these reasons.
func raceIs(r *Refusal, code connect.Code, reasons ...refusal.Reason) bool {
	return r != nil && r.Code == code && slices.Contains(reasons, r.Reason)
}

// raceNothingBroke checks that the service wrote no error. A deadlock is one, and so is a lock nobody let go in time.
func raceNothingBroke(w *World) {
	w.T.Helper()
	for _, line := range w.Log.all() {
		if line.Level >= zapcore.ErrorLevel {
			w.T.Errorf("the service wrote the error %q: %v", line.Message, line.ContextMap())
		}
	}
}

// raceAnswer is what one call came back with, on whichever goroutine it was made.
type raceAnswer[Res any] struct {
	res     *Res
	refused *Refusal
}

func raceTry[Req, Res any](w *World, call Call[Req, Res], req *Req) raceAnswer[Res] {
	res, refused := Try(w, call, req)
	return raceAnswer[Res]{res: res, refused: refused}
}

// raceMany does n things, raceWidth of them at a time, and returns what each came back with.
func raceMany[Out any](w *World, n int, do func(i int) Out) []Out {
	w.T.Helper()
	out := make([]Out, 0, n)
	for first := 0; first < n; first += raceWidth {
		out = append(out, AtOnce(w, min(raceWidth, n-first), func(i int) Out { return do(first + i) })...)
	}
	return out
}

// raceDo makes n calls that must all work, and returns their answers.
func raceDo[Req, Res any](w *World, n int, call func(i int) Call[Req, Res], req func(i int) *Req) []*Res {
	w.T.Helper()
	answers := raceMany(w, n, func(i int) raceAnswer[Res] { return raceTry(w, call(i), req(i)) })
	out := make([]*Res, n)
	for i, a := range answers {
		if a.refused != nil {
			w.T.Fatalf("%T number %d of %d was refused: %v, %s (%s)", new(Req), i, n, a.refused.Code, a.refused.Says, a.refused.Reason)
		}
		out[i] = a.res
	}
	return out
}

// raceCodes has every device ask for a code to its name, and returns what each has to send to finish its proof. The
// mail is read once for all of them.
func raceCodes(w *World, use pb.ProofUse, devices []*Device, names []string) []*pb.FinishProofRequest {
	w.T.Helper()
	asked := raceDo(w, len(devices),
		func(i int) Call[pb.StartProofRequest, pb.StartProofResponse] { return devices[i].StartProof },
		func(i int) *pb.StartProofRequest {
			return &pb.StartProofRequest{
				Use: use, Way: pb.Way_WAY_EMAIL_CODE, Address: names[i], Product: devices[i].Person.product.ID, Language: "en",
			}
		})
	last := map[string][]string{}
	for _, letter := range w.Post.To("") {
		if codes := codesIn(letter.Text); len(codes) > 0 { // News may have come to the same name.
			last[strings.ToLower(letter.To)] = codes
		}
	}
	typed := make([]*pb.FinishProofRequest, len(devices))
	for i, name := range names {
		codes := last[strings.ToLower(name)]
		if len(codes) != 1 {
			w.T.Fatalf("the newest mail with a code to %s has %d of them, and must have one", name, len(codes))
		}
		raceSecret(w, i, "a code that was sent", codes[0])
		typed[i] = &pb.FinishProofRequest{ProofId: asked[i].GetProofId(), Answer: &pb.FinishProofRequest_Code{Code: codes[0]}}
	}
	return typed
}

// raceSignUps signs a crowd up, each with a name of their own, and returns the device each of them holds.
func raceSignUps(w *World, names []string) []*Device {
	w.T.Helper()
	devices := make([]*Device, len(names))
	for i, name := range names {
		devices[i] = w.Person(name).Device("Laptop")
	}
	typed := raceCodes(w, pb.ProofUse_PROOF_USE_SIGN_IN, devices, names)
	answers := raceDo(w, len(devices),
		func(i int) Call[pb.FinishProofRequest, pb.FinishProofResponse] { return devices[i].FinishProof },
		func(i int) *pb.FinishProofRequest {
			typed[i].MakeAccount = true
			return typed[i]
		})
	for i, answer := range answers {
		session := answer.GetSignedIn()
		if !session.GetNewAccount() {
			w.T.Fatalf("signing up with %s led to %s, and must make an account", names[i], ledTo(answer))
		}
		d := devices[i]
		d.Person.ID, d.Session = session.GetUser().GetId(), session
		d.proved = map[pb.Way]time.Time{pb.Way_WAY_EMAIL_CODE: w.Clock.Now()}
		raceHolds(i, d, session.GetAccessToken(), session.GetRefreshToken())
	}
	return devices
}

// raceHolds gives number i of a crowd the tokens of its session.
func raceHolds(i int, d *Device, access, refresh string) {
	raceSecret(d.w, i, "an access token", access)
	raceSecret(d.w, i, "a refresh token", refresh)
	d.Access, d.Refresh = access, refresh
}

// raceShown proves a name on each device for one call, and returns the ids that call takes.
func raceShown(w *World, devices []*Device, names []string) []string {
	w.T.Helper()
	typed := raceCodes(w, pb.ProofUse_PROOF_USE_ONE_CALL, devices, names)
	answers := raceDo(w, len(devices),
		func(i int) Call[pb.FinishProofRequest, pb.FinishProofResponse] { return devices[i].FinishProof },
		func(i int) *pb.FinishProofRequest { return typed[i] })
	ids := make([]string, len(answers))
	for i, answer := range answers {
		if answer.GetProved() == nil {
			w.T.Fatalf("proving %s for one call led to %s", names[i], ledTo(answer))
		}
		ids[i] = answer.GetProofId()
	}
	return ids
}

// raceJoins gives everybody a place as a member, on the word of the product's staff.
func raceJoins(w *World, c *Company, devices []*Device) {
	w.T.Helper()
	staff := w.Staffed()
	raceDo(w, len(devices),
		func(int) Call[pb.AdminAddTenantMemberRequest, pb.AdminAddTenantMemberResponse] {
			return staff.AdminAddTenantMember
		},
		func(i int) *pb.AdminAddTenantMemberRequest {
			return &pb.AdminAddTenantMemberRequest{
				ProjectId: c.product.ID, TenantId: c.ID, UserId: devices[i].Person.ID, Reason: "They were members before.",
			}
		})
}

// raceEntries has every device enter a company, and returns the visits.
func raceEntries(w *World, c *Company, devices []*Device) []*Visit {
	w.T.Helper()
	answers := raceDo(w, len(devices),
		func(i int) Call[pb.RefreshTokenRequest, pb.RefreshTokenResponse] { return devices[i].RefreshToken },
		func(i int) *pb.RefreshTokenRequest {
			return &pb.RefreshTokenRequest{RefreshToken: devices[i].Refresh, TenantId: c.ID}
		})
	visits := make([]*Visit, len(devices))
	for i, answer := range answers {
		raceSecret(w, i, "a refresh token", answer.GetRefreshToken())
		raceSecret(w, i, "a company's token", answer.GetAccessToken())
		devices[i].Refresh = answer.GetRefreshToken()
		visits[i] = devices[i].visit(c, answer.GetAccessToken())
	}
	return visits
}

// raceRenewals gives every device a new token, as those of a session last a few minutes.
func raceRenewals(w *World, devices []*Device) {
	w.T.Helper()
	answers := raceDo(w, len(devices),
		func(i int) Call[pb.RefreshTokenRequest, pb.RefreshTokenResponse] { return devices[i].RefreshToken },
		func(i int) *pb.RefreshTokenRequest { return &pb.RefreshTokenRequest{RefreshToken: devices[i].Refresh} })
	for i, answer := range answers {
		raceHolds(i, devices[i], answer.GetAccessToken(), answer.GetRefreshToken())
	}
}

// raceForgets leaves out all but the first secrets of a crowd, as raceSought says. It is called when a crowd is done.
func raceForgets(w *World) {
	const first = 200
	w.mu.Lock()
	defer w.mu.Unlock()
	w.secrets = w.secrets[:min(first, len(w.secrets))]
}

// raceAsked is an app that asks a person whether to open, or why it did not come to that.
type raceAsked struct {
	ask *appAsk
	err error
}

// raceAsksToOpen has every device begin to open an app, and returns the requests that wait for a yes.
func raceAsksToOpen(w *World, a *App, devices []*Device) []*appAsk {
	w.T.Helper()
	began := raceMany(w, len(devices), func(i int) raceAsked {
		ask, err := devices[i].asksFor(a, "/")
		return raceAsked{ask, err}
	})
	asks := make([]*appAsk, len(began))
	for i, b := range began {
		if b.err != nil {
			w.T.Fatalf("number %d of %d began to open %s: %v", i, len(began), a.name(), b.err)
		}
		asks[i] = b.ask
	}
	return asks
}

// raceOpening is what came of a yes to an app: who is inside, or what the yes was refused with, or why the browser did
// not get in though the yes was taken.
type raceOpening struct {
	in      *Inside
	refused *Refusal
	err     error
}

// raceSaysYes opens an app that asked, on any goroutine.
func raceSaysYes(ask *appAsk) raceOpening {
	to, refused := ask.decides(0, true)
	if refused != nil {
		return raceOpening{refused: refused}
	}
	in, err := ask.lands(to)
	return raceOpening{in: in, err: err}
}

// raceOpens has every device open an app whose door asks for no more than they proved.
func raceOpens(w *World, a *App, devices []*Device) []*Inside {
	w.T.Helper()
	asks := raceAsksToOpen(w, a, devices)
	opened := raceMany(w, len(asks), func(i int) raceOpening { return raceSaysYes(asks[i]) })
	inside := make([]*Inside, len(opened))
	for i, o := range opened {
		if o.refused != nil || o.err != nil {
			w.T.Fatalf("number %d of %d opened %s and was told %s, and then: %v", i, len(opened), a.name(), raceWords(o.refused), o.err)
		}
		inside[i] = o.in
	}
	return inside
}
