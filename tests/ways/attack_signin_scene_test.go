//go:build e2e

package ways

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/email"
	"github.com/elloloop/identity/pkg/jwt"
)

const (
	// attackSignUse is what a proof is begun for that is to open a session.
	attackSignUse = pb.ProofUse_PROOF_USE_SIGN_IN
	// attackSignSecret is the password of whoever is attacked.
	attackSignSecret = "Seven lanterns on a bridge! 7"
)

// attackSignLink is a sign-in somebody asked for, and what its mail brought.
type attackSignLink struct {
	asked             *Proof
	link, token, code string
}

// attackSignAsks asks for a sign-in by mail that comes back to a page of the product's app, and reads the mail.
func attackSignAsks(d *Device, name, page string) attackSignLink {
	w := d.w
	w.T.Helper()
	asked := d.Begin(&Typed{Name: name}, attackSignUse, func(r *pb.StartProofRequest) { r.RedirectUri = page })
	letter := signInLetter(w, name)
	link := letter.Link(w)
	return attackSignLink{asked: asked, link: link, token: signInToken(w, link), code: letter.Code(w)}
}

// attackSignCaught is an authenticator's code that somebody saw, and types themselves.
type attackSignCaught string

// Way is an authenticator.
func (k attackSignCaught) Way() pb.Way { return pb.Way_WAY_AUTHENTICATOR }

// Start says that a code of an authenticator follows.
func (k attackSignCaught) Start(r *pb.StartProofRequest) { r.Way = pb.Way_WAY_AUTHENTICATOR }

// Answer types the code that was seen.
func (k attackSignCaught) Answer(_ *World, _ *pb.StartProofResponse, r *pb.FinishProofRequest) {
	r.Answer = &pb.FinishProofRequest_Code{Code: string(k)}
}

// attackSignFirst proves the first of two steps, and returns the proof the second goes on from.
func attackSignFirst(d *Device, key Key) string {
	w := d.w
	w.T.Helper()
	answer := d.Begin(key, attackSignUse).Finish()
	Asks(w.T, []*pb.ProofStep{answer.GetNext()}, pb.Way_WAY_AUTHENTICATOR)
	return answer.GetProofId()
}

// attackSignSecond begins the second of two steps.
func attackSignSecond(d *Device, after string, key Key) *Proof {
	d.w.T.Helper()
	return d.Begin(key, attackSignUse, func(r *pb.StartProofRequest) { r.AfterProofId = after })
}

// attackSignSessions is how many sessions an account has open.
func attackSignSessions(d *Device) int {
	d.w.T.Helper()
	return len(Do(d.w, d.ListMySessions, &pb.ListMySessionsRequest{}).GetSessions())
}

// attackSignWrong are the reasons the log gives for an answer that was right once and is wrong now.
var attackSignWrong = []refusal.Reason{
	refusal.CodeWrong, refusal.PasskeyWrong, refusal.ProviderAnswerInvalid, refusal.ConnectionAnswerUnasked, refusal.ProofAnswerWrong,
}

// attackSignOnce makes several calls at one moment that all try the same answer. One of them opens the account of who
// it belongs to, and the others are refused as a wrong answer is. Each call returns the account it opened.
func attackSignOnce(whose *Person, what string, tries ...func() (string, *Refusal)) {
	w := whose.w
	w.T.Helper()
	type end struct {
		opened  string
		refused *Refusal
	}
	in := 0
	for _, one := range AtOnce(w, len(tries), func(i int) end {
		opened, refused := tries[i]()
		return end{opened, refused}
	}) {
		switch {
		case one.refused == nil:
			in++
			Equal(w.T, "whose account "+what+" opens", one.opened, whose.ID)
		case one.refused.Code != connect.CodeUnauthenticated || !slices.Contains(attackSignWrong, one.refused.Reason):
			w.T.Errorf("%s, at once with another try, was refused with %v (%s), and must be as a wrong answer is",
				what, one.refused.Code, one.refused.Reason)
		}
	}
	Equal(w.T, "how many of "+strconv.Itoa(len(tries))+" tries at once "+what+" lets in", in, 1)
}

// attackSignTry answers a proof as one of the tries of attackSignOnce.
func attackSignTry(p *Proof) func() (string, *Refusal) {
	return func() (string, *Refusal) {
		answer, refused := p.Try()
		return answer.GetSignedIn().GetUser().GetId(), refused
	}
}

// attackSignBreaks makes the database refuse every write to one table, until mend is called.
func attackSignBreaks(w *World, table string) (mend func()) {
	w.T.Helper()
	run := func(statements ...string) {
		w.T.Helper()
		w.Database.ask(func(ctx context.Context, conn *pgx.Conn) error {
			for _, statement := range statements {
				if _, err := conn.Exec(ctx, statement); err != nil {
					return err
				}
			}
			return nil
		})
	}
	run(
		`CREATE FUNCTION attack_refuses() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN RAISE EXCEPTION 'this write is refused'; END $$`,
		`CREATE TRIGGER attack_refuses BEFORE INSERT OR UPDATE OR DELETE ON `+pgx.Identifier{table}.Sanitize()+`
			FOR EACH ROW EXECUTE FUNCTION attack_refuses()`,
	)
	return func() {
		w.T.Helper()
		run(`DROP FUNCTION attack_refuses() CASCADE`)
	}
}

// attackSignAnswer is what a plain request is answered with, as a browser or a mail scanner sends one.
type attackSignAnswer struct {
	status int
	header http.Header
	body   string
}

// attackSignFetch asks for an address, and follows no redirect. A header named Host is the host the request says it is
// for, whatever its address is.
func attackSignFetch(w *World, d *Device, method, address, body string, header http.Header) attackSignAnswer {
	w.T.Helper()
	r, err := http.NewRequestWithContext(w.T.Context(), method, address, strings.NewReader(body))
	if err != nil {
		w.T.Fatalf("writing a request for a page: %v", withoutAddress(err))
	}
	maps.Copy(r.Header, header)
	r.Host = header.Get("Host")
	client := &http.Client{Transport: w.transport(d), CheckRedirect: staysThere}
	res, err := client.Do(r)
	if err != nil {
		w.T.Fatalf("asking for a page: %v", withoutAddress(err))
	}
	defer func() { _ = res.Body.Close() }()
	text, err := io.ReadAll(res.Body)
	if err != nil {
		w.T.Fatalf("reading a page: %v", err)
	}
	return attackSignAnswer{status: res.StatusCode, header: res.Header, body: string(text)}
}

// attackSignScanned fetches a mail's link again and again without the app that asked for it, as a scanner does, and
// checks that nothing is given out for it: no session, and none of what is hidden.
func attackSignScanned(w *World, link string, hidden ...string) {
	w.T.Helper()
	for range 5 {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			answer := attackSignFetch(w, nil, method, link, "", nil)
			if cookies := len(answer.header.Values("Set-Cookie")); cookies > 0 {
				w.T.Errorf("%s of a mail's link was answered with %d cookies", method, cookies)
			}
			for _, one := range append(slices.Clone(hidden), tokenStart) {
				if strings.Contains(strings.ToLower(answer.body), strings.ToLower(one)) {
					w.T.Errorf("%s of a mail's link was answered with something that only its reader may have", method)
				}
			}
		}
	}
}

// attackSignState is what a proof sent along to the page of a provider or a company, by which it knows its answer again.
func attackSignState(p *Proof, parameter string) string {
	p.d.w.T.Helper()
	page, err := url.Parse(p.Asked.GetRedirectUrl())
	if err != nil || page.Query().Get(parameter) == "" {
		p.d.w.T.Fatalf("a proof sends nobody to a page with %s", parameter) // The error would print the address.
	}
	return page.Query().Get(parameter)
}

// attackSignQR is a sign-in that a device shows as a picture, with a number beside it.
type attackSignQR struct {
	d     *Device
	asked *pb.InitiateQrLoginResponse
}

// attackSignShows asks for a sign-in on a device that is to be approved on another. The device says itself what it is
// called.
func attackSignShows(d *Device, called string) attackSignQR {
	d.w.T.Helper()
	asked := Do(d.w, d.InitiateQrLogin, &pb.InitiateQrLoginRequest{DeviceInfo: called})
	d.w.secret("what a device asks with for the session it waits for", asked.GetPollSecret())
	return attackSignQR{d: d, asked: asked}
}

// approval lets the device in, where the number is the one it shows.
func (q attackSignQR) approval(number string) *pb.ApproveQrLoginRequest {
	return &pb.ApproveQrLoginRequest{SessionId: q.asked.GetSessionId(), Approve: true, Number: number}
}

// poll is the device's question for the session it waits for.
func (q attackSignQR) poll() *pb.PollQrLoginRequest {
	return &pb.PollQrLoginRequest{SessionId: q.asked.GetSessionId(), PollSecret: q.asked.GetPollSecret()}
}

// gets checks that the device is told where its sign-in stands, and gets nothing else.
func (q attackSignQR) gets(status pb.QrLoginStatus) {
	q.d.w.T.Helper()
	Equal(q.d.w.T, "what a device gets that is not let in", Do(q.d.w, q.d.PollQrLogin, q.poll()), &pb.PollQrLoginResponse{Status: status})
}

// enters signs the device in, which must have been approved, and returns whose account it opens.
func (q attackSignQR) enters() string {
	w := q.d.w
	w.T.Helper()
	in := Do(w, q.d.PollQrLogin, q.poll())
	if in.GetStatus() != pb.QrLoginStatus_QR_LOGIN_STATUS_APPROVED {
		w.T.Fatalf("%q was approved, and is told %v", q.d.Name, in.GetStatus())
	}
	q.d.holds(in.GetAccessToken(), in.GetRefreshToken())
	return in.GetUser().GetId()
}

// attackSignRun is the service of a World, with what a journey needs to see of it that nobody outside can: every span of
// its traces, and every mail it hands over, also one that no relay takes. Its key for tokens can break.
type attackSignRun struct {
	w     *World
	spans *tracetest.SpanRecorder
	key   *attackSignKey
}

// attackSigns is everything that a service signs.
type attackSigns interface {
	jwt.Signer
	jwt.OIDCLogoutSigner
	jwt.LogoutTokenSigner
	SignProgramToken(ctx context.Context, claims map[string]any) (string, error)
	// Now is the clock that the times of a token are checked by.
	Now() time.Time
}

// attackSignKey signs as the World's own key does, until it breaks.
type attackSignKey struct {
	attackSigns
	broken atomic.Bool
}

// SignAccessToken signs a token, or panics where the key is broken.
func (k *attackSignKey) SignAccessToken(ctx context.Context, claims jwt.Claims, lasts time.Duration) (string, error) {
	if k.broken.Load() {
		panic("the key of the tokens is broken")
	}
	return k.attackSigns.SignAccessToken(ctx, claims, lasts)
}

// attackSignRelay hands every mail on to the World's own, once it knows what is secret in it.
type attackSignRelay struct{ w *World }

// Send takes one mail.
func (r attackSignRelay) Send(ctx context.Context, m email.Message) error {
	for _, code := range codesIn(m.Text) {
		r.w.secret("a code in a mail", code)
	}
	for _, link := range linksIn(m.Text) {
		page, err := url.Parse(link.href)
		if err != nil {
			return errors.New("the link of a mail is no address") // The error itself would print the link.
		}
		if token := page.Query().Get("token"); token != "" {
			r.w.secret("the link of a mail", token)
		}
	}
	return r.w.Post.Send(ctx, m)
}

// attackSignRuns starts such a service in the place of those that run.
func attackSignRuns(w *World) *attackSignRun {
	w.T.Helper()
	signer, can := w.signer.(attackSigns)
	if !can {
		w.T.Fatalf("the World signs with a %T, which cannot sign everything", w.signer)
	}
	r := &attackSignRun{w: w, spans: tracetest.NewSpanRecorder(), key: &attackSignKey{attackSigns: signer}}
	o := w.options()
	o.TracerProvider = sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(r.spans))
	o.Signer, o.EmailTransport = r.key, attackSignRelay{w}

	server, err := identityserver.New(w.T.Context(), o)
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
	w.mu.Lock()
	old := w.nodes
	w.nodes = []*Node{n}
	w.mu.Unlock()
	for _, one := range old {
		one.end()
	}
	return r
}

// attackSignHalved is how long a secret is whose halves are looked for too. The half of a shorter one is found by chance.
const attackSignHalved = 24

// finds looks for every secret the journey was shown, whole and by its halves, in all tables, lines, events and traces.
// It says where one is, and never what it is.
func (r *attackSignRun) finds() {
	w := r.w
	w.T.Helper()
	events := r.events()
	secrets, sought := w.known()
	for _, whole := range slices.Clone(secrets) {
		middle := len(whole.text) / 2
		if len(whole.text) < attackSignHalved {
			continue
		}
		for _, half := range []string{whole.text[:middle], whole.text[middle:]} {
			secrets = append(secrets, secretOf{from: "a half of " + whole.from, text: half})
			sought = append(sought, tracesOf(w.T, half))
		}
	}
	for i, columns := range w.Database.find(sought...) {
		if len(columns) > 0 {
			w.T.Errorf("%s was written to %s", secrets[i].from, strings.Join(columns, ", "))
		}
	}
	search := searchFor(sought...)
	for place, written := range map[string][]string{"a line": w.Log.asWritten(), "an event": events, "a trace": r.traced()} {
		for _, text := range written {
			for _, i := range search.in(strings.ToLower(withoutTimes(text))) {
				w.T.Errorf("%s is in %s", secrets[i].from, place)
			}
		}
	}
}

// events are those the product's listener was sent, as they arrived.
func (r *attackSignRun) events() []string {
	l := r.w.Events
	r.w.T.Helper()
	if len(l.Heard("")) == 0 {
		r.w.T.Error("nothing was told to whoever listens, so nothing was looked for there")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	bodies := make([]string, len(l.heard))
	for i, one := range l.heard {
		bodies[i] = one.body
	}
	return bodies
}

// traced is what the spans of all calls so far say, each as one text.
func (r *attackSignRun) traced() []string {
	r.w.T.Helper()
	spans := r.spans.Ended()
	if len(spans) == 0 {
		r.w.T.Error("no call was traced, so nothing was looked for there")
	}
	texts := make([]string, len(spans))
	for i, span := range spans {
		said, attributes := []string{span.Name(), span.Status().Description}, slices.Clone(span.Attributes())
		for _, event := range span.Events() {
			said, attributes = append(said, event.Name), append(attributes, event.Attributes...)
		}
		for _, one := range attributes {
			said = append(said, string(one.Key)+"="+one.Value.String())
		}
		texts[i] = strings.Join(said, " ")
	}
	return texts
}

// attackSignMakes has a company make an account for somebody, and returns whose it is. A code sets it up.
func attackSignMakes(c *Company, username, reads string) (userID string) {
	c.w.T.Helper()
	return Do(c.w, c.Admin().CreateTenantInvitation, &pb.CreateTenantInvitationRequest{
		TenantId: c.ID, Email: reads, Role: identity.RoleMember,
		AccountUsername: username, AccountDomain: c.Domains[0], DisplayName: "Somebody new",
	}).GetInvitation().GetUserId()
}

// attackSignHanded is a new code that sets an account of a company's up, as its admin gives it to somebody by hand.
func attackSignHanded(c *Company, userID string) string {
	c.w.T.Helper()
	code := Do(c.w, c.Admin().ResetManagedAccount, &pb.ResetManagedAccountRequest{
		TenantId: c.ID, UserId: userID, HandOver: true,
	}).GetSetupCode()
	c.w.secret("the code that sets an account up", code)
	return code
}

// attackSignSetsUp sets an account up with a code that was given by hand.
func attackSignSetsUp(name, code string) *pb.SignUpWithTenantInvitationRequest {
	return &pb.SignUpWithTenantInvitationRequest{Token: code, AccountName: name, Password: attackSignSecret}
}

// attackSignMail is a mail service of a product. It asks the service whose the passwords are that people type in their
// mail apps, and calls with an id and a secret of its own.
type attackSignMail struct {
	Client
	of       *Product
	resource string
	id       string
	secret   string
}

// attackSignMailService registers a mail service.
func attackSignMailService(of *Product, resource string) attackSignMail {
	w := of.w
	w.T.Helper()
	made := Do(w, w.Staffed().AdminRegisterResourceServer, &pb.AdminRegisterResourceServerRequest{ProjectId: of.ID, Resource: resource})
	m := attackSignMail{of: of, resource: resource, id: made.GetResourceServer().GetResourceServerId(), secret: made.GetSecret()}
	w.secret("the secret of a mail service", m.secret)
	m.Client = m.calling(of, m.secret)
	return m
}

// calling is whoever calls a product as this mail service, with a secret.
func (m attackSignMail) calling(at *Product, secret string) Client {
	both := url.QueryEscape(m.id) + ":" + url.QueryEscape(secret)
	return at.w.client(at.Host, oneHeader("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(both))))
}

// asks asks whose an address and a password are. All of the answer is empty where they are nobody's.
func (m attackSignMail) asks(address, password string) *pb.CheckAppPasswordResponse {
	m.of.w.T.Helper()
	return Do(m.of.w, m.CheckAppPassword, &pb.CheckAppPasswordRequest{Address: address, Password: password})
}

// opensNothing checks that an address and a password are answered as those of nobody.
func (m attackSignMail) opensNothing(what, address, password string) {
	m.of.w.T.Helper()
	Equal(m.of.w.T, "what a mail service is told of "+what, m.asks(address, password), &pb.CheckAppPasswordResponse{})
}

// opens checks that an address and a password are somebody's.
func (m attackSignMail) opens(userID, address, password string) {
	m.of.w.T.Helper()
	Equal(m.of.w.T, "whose mail a password opens", m.asks(address, password).GetUserId(), userID)
}

// makes makes a password for a mail app, for an address of somebody's own.
func (m attackSignMail) makes(d *Device, address string) *pb.CreateAppPasswordResponse {
	d.w.T.Helper()
	d.Recently()
	made := Do(d.w, d.CreateAppPassword, &pb.CreateAppPasswordRequest{
		Name: "Mail", IdentifierId: d.Has(address).GetId(), Resource: m.resource,
	})
	d.w.secret("a password for a mail app", made.GetPassword())
	return made
}

// attackSignSaid is what an authenticator says as it signs: for which site, what the person did, and how often it was
// used.
type attackSignSaid struct {
	site  string
	flags byte
	count uint32
}

// attackSignForged is a passkey whose answer is not what a device gives on the product's own page. before changes what
// it signs, and after what it signed.
type attackSignForged struct {
	*Passkey
	before func(page *passkeyClient, said *attackSignSaid)
	after  func(answer *passkeyResponse)
}

// Answer signs whatever challenge it is given, for whichever site and account.
func (k attackSignForged) Answer(w *World, asked *pb.StartProofResponse, r *pb.FinishProofRequest) {
	w.T.Helper()
	page := passkeyClient{Type: "webauthn.get", Challenge: passkeyOptionsIn(w, asked.GetPasskeyOptionsJson()).Challenge, Origin: k.page()}
	said := attackSignSaid{site: k.Site, flags: passkeyTouched | passkeyUnlocked, count: k.count.Add(1)}
	if k.before != nil {
		k.before(&page, &said)
	}
	answer := passkeyResponse{Client: passkeyJSON(w, page), Data: passkeyData(said.site, said.flags, said.count), Handle: k.Handle}
	client := sha256.Sum256(answer.Client)
	digest := sha256.Sum256(slices.Concat(answer.Data, client[:]))
	signature, err := ecdsa.SignASN1(rand.Reader, k.key, digest[:])
	if err != nil {
		w.T.Fatalf("signing with a passkey: %v", err)
	}
	answer.Signature = signature
	if k.after != nil {
		k.after(&answer)
	}
	r.Answer = &pb.FinishProofRequest_PasskeyJson{PasskeyJson: string(passkeyJSON(w, passkeyCredential{
		ID: k.ID, RawID: k.ID, Type: "public-key", Response: answer,
	}))}
}

// attackSignUnframed checks that a browser is told to show an answer in no other page.
func attackSignUnframed(w *World, what string, header http.Header) {
	w.T.Helper()
	Equal(w.T, "who may show "+what+" in a frame", header.Get("X-Frame-Options"), "DENY")
	if policy := header.Get("Content-Security-Policy"); !strings.Contains(policy, "frame-ancestors 'none'") {
		w.T.Errorf("%s may be shown in a frame, by the policy %q", what, policy)
	}
}

// attackSignCarries are the values of an address that somebody may sign in with, or go on with a sign-in that is
// another's.
var attackSignCarries = []string{"code", "state", "token", "request_id", "SAMLRequest", "SAMLResponse", "RelayState"}

// attackSignIsKey says whether an address carries one of them.
func attackSignIsKey(address string) bool {
	at, err := url.Parse(address)
	return err == nil && slices.ContainsFunc(attackSignCarries, at.Query().Has)
}

// attackSignGuards checks what a browser is told with an answer of a product's own host, so that nobody on its network
// learns anything of the next one: TLS alone for a year or more, no frame, and no word to other sites of where it was.
// Its cookies are for this host, and no script reads them. An address that carries a code is kept by nobody.
func attackSignGuards(w *World, what, address string, header http.Header) {
	w.T.Helper()
	const year = 365 * 24 * 60 * 60
	var lasts int
	for part := range strings.SplitSeq(header.Get("Strict-Transport-Security"), ";") {
		seconds, is := strings.CutPrefix(strings.TrimSpace(part), "max-age=")
		if !is {
			continue
		}
		var err error
		if lasts, err = strconv.Atoi(seconds); err != nil {
			w.T.Errorf("%s says for how long to use TLS alone with what is no number: %v", what, err)
		}
	}
	if lasts < year {
		w.T.Errorf("%s asks a browser for TLS alone for %d seconds, which is less than a year", what, lasts)
	}
	attackSignUnframed(w, what, header)
	if sends := header.Get("Referrer-Policy"); !slices.Contains([]string{"no-referrer", "same-origin", "origin", "strict-origin"}, sends) {
		w.T.Errorf("%s sends its address on to other sites, by the policy %q", what, sends)
	}
	for _, cookie := range (&http.Response{Header: header}).Cookies() {
		if !cookie.Secure || !cookie.HttpOnly || cookie.Domain != "" || cookie.Path != "/" {
			w.T.Errorf("%s sets the cookie %s, which leaves TLS, or this host, or is read by scripts", what, cookie.Name)
		}
	}
	if attackSignIsKey(address) || attackSignIsKey(header.Get("Location")) {
		Equal(w.T, "what may keep "+what, header.Get("Cache-Control"), "no-store")
	}
}

// attackSignWatched is the way of a browser on which each answer of a product's own host is looked at.
type attackSignWatched struct {
	b *appBrowser
	// redirects and cookies are how many there were.
	redirects, cookies int
}

// attackSignWatches begins to look at what a device's browser is answered.
func attackSignWatches(d *Device) *attackSignWatched {
	b := d.browser()
	watched := &attackSignWatched{b: b}
	b.client.Transport = watched
	return watched
}

// RoundTrip sends a request on as the browser does.
func (s *attackSignWatched) RoundTrip(r *http.Request) (*http.Response, error) {
	res, err := s.b.RoundTrip(r)
	if err != nil || !s.b.ofTheService(r.URL.Host) {
		return res, err
	}
	attackSignGuards(s.b.d.w, "the answer at "+r.URL.Path, r.URL.String(), res.Header)
	s.cookies += len(res.Cookies())
	if res.Header.Get("Location") != "" {
		s.redirects++
	}
	return res, nil
}
