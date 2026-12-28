package older

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/account"
	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/proof"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// ownHold is how many days an account changes nothing after a recovery address opened it.
const ownHold = 7

func TestAnOlderAppChangesWhatAnAccountIsKnownBy(t *testing.T) {
	t.Parallel()
	const second = "second@mail.example"
	w, ctx := newOwnServer(t)
	alice := w.person(ctx, t, ownEmail(ownAlice))
	require.Equal(t, ownShown{Address: ownAlice}, w.shows(alice, t))

	// Another address, by the password and a link.
	require.NoError(t, w.s.AskChange(alice, ownNew, ownPassword))
	mail := w.last(t)
	assert.Equal(t, ownNew, mail.To)
	assert.Equal(t, pageChange, mail.Page)
	assert.Equal(t, ownShown{Address: ownAlice}, w.shows(alice, t))
	u, err := w.s.ConfirmChange(alice, mail.link())
	require.NoError(t, err)
	assert.Equal(t, ownNew, u.Email)
	assert.Equal(t, ownShown{Address: ownNew}, w.shows(alice, t))
	assert.Contains(t, w.news(), "main_address_changed "+ownAlice)
	assert.Contains(t, w.news(), "way_removed "+ownAlice)
	assert.True(t, w.isOpen(alice, t))

	// A number, another in its place, and none.
	for _, number := range []string{ownNumber, ownAnother} {
		require.NoError(t, w.s.AskPhone(alice, number))
		u, err = w.s.VerifyPhone(alice, number, w.last(t).code())
		require.NoError(t, err)
		assert.Equal(t, number, u.PhoneNumber)
		assert.Equal(t, ownShown{Address: ownNew, Number: number}, w.shows(alice, t))
	}
	u, err = w.s.RemovePhone(alice)
	require.NoError(t, err)
	assert.Empty(t, u.PhoneNumber)
	assert.Equal(t, ownShown{Address: ownNew}, w.shows(alice, t))

	// Two addresses that only get the account back.
	for _, address := range []string{ownBackup, second} {
		require.NoError(t, w.s.AskRecovery(alice, address))
		_, err = w.s.VerifyRecovery(alice, address, w.last(t).code())
		require.NoError(t, err)
		w.passes(1)
	}
	both := ownShown{Address: ownNew, Recovery: []string{ownBackup, second}}
	assert.Equal(t, both, w.shows(alice, t))

	// One of them opens the account, which then changes nothing for a while.
	w.passes(ownWait)
	require.NoError(t, w.s.SendCode(ctx, ownBackup, ""))
	mail = w.last(t)
	require.Equal(t, ownBackup, mail.To)
	in, err := w.s.Code(ctx, ownBackup, mail.code())
	require.NoError(t, err)
	require.NotNil(t, in.SignedIn)
	require.Equal(t, identity.CallerOf(alice).UserID, in.SignedIn.UserID)
	back := ownFrom(ctx, in.SignedIn.UserID, in.SignedIn.SID)
	until := w.clock.Load() + ownHold*ownDay
	held := both
	held.HoldUntilMs = until
	assert.Equal(t, held, w.shows(alice, t))
	w.refusesHeld(back, t)
	w.passes(ownHold*ownDay - 1)
	w.refusesHeld(back, t)
	assert.Equal(t, held, w.shows(alice, t))
	w.passes(1)
	assert.Equal(t, both, w.shows(alice, t))

	// The session goes with the address that opened it.
	r, err := w.s.RemoveRecovery(alice, ownBackup)
	require.NoError(t, err)
	assert.Equal(t, []string{second}, ownAddresses(r))
	assert.Equal(t, ownShown{Address: ownNew, Recovery: []string{second}}, w.shows(alice, t))
	assert.False(t, w.isOpen(back, t))
	assert.True(t, w.isOpen(alice, t))

	// An account at a provider comes and goes, and stays where it is the last way in.
	linked := ownShown{Address: ownNew, Recovery: []string{second}, Links: []string{"1234"}}
	w.links(alice, t)
	assert.Equal(t, linked, w.shows(alice, t))
	require.NoError(t, w.s.Unlink(alice, "google", "1234"))
	assert.Equal(t, ownShown{Address: ownNew, Recovery: []string{second}}, w.shows(alice, t))
	w.links(alice, t)
	ids, err := w.accounts.Of(alice, identity.CallerOf(alice).UserID)
	require.NoError(t, err)
	address, has := shown(ids, identity.KindEmail)
	require.True(t, has)
	require.NoError(t, w.accounts.RemoveIdentifier(alice, address.ID))
	signinRefused(t, w.s.Unlink(alice, "google", "1234"), connect.CodeFailedPrecondition, refusal.IdentifierLastWay, sayLast)
	assert.Equal(t, ownShown{Recovery: []string{second}, Links: []string{"1234"}}, w.shows(alice, t))
}

func TestTwoOlderAppsWantOneAddress(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		kind string
		// has is what each of the two has besides their address, and wants what both of them want in a round.
		has   [2][]identity.Identifier
		wants string
		say   string
		// before is what each of them is shown with at first, and field where that is.
		before  [2]string
		field   func(ownShown) string
		ask     func(who context.Context, w *ownServer, wanted string) error
		confirm func(who context.Context, w *ownServer, wanted string, sent ownMail) error
	}{
		{
			name:   "an address",
			kind:   identity.KindEmail,
			wants:  "both%02d@new.example",
			say:    sayHeld,
			before: [2]string{ownAlice, "bob@beta.example"},
			field:  func(s ownShown) string { return s.Address },
			ask: func(who context.Context, w *ownServer, wanted string) error {
				return w.s.AskChange(who, wanted, ownPassword)
			},
			confirm: func(who context.Context, w *ownServer, _ string, sent ownMail) error {
				_, err := w.s.ConfirmChange(who, sent.link())
				return err
			},
		},
		{
			name:   "a number",
			kind:   identity.KindPhone,
			has:    [2][]identity.Identifier{{ownPhone("+15550190")}, {ownPhone("+15550191")}},
			wants:  "+155501%02d",
			say:    sayPhoneTaken,
			before: [2]string{"+15550190", "+15550191"},
			field:  func(s ownShown) string { return s.Number },
			ask: func(who context.Context, w *ownServer, wanted string) error {
				return w.s.AskPhone(who, wanted)
			},
			confirm: func(who context.Context, w *ownServer, wanted string, sent ownMail) error {
				_, err := w.s.VerifyPhone(who, wanted, sent.code())
				return err
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newOwnServer(t)
			people := [2]context.Context{
				w.person(ctx, t, append([]identity.Identifier{ownEmail(ownAlice)}, tt.has[0]...)...),
				w.person(ctx, t, append([]identity.Identifier{ownEmail("bob@beta.example")}, tt.has[1]...)...),
			}
			defer w.neverWithout(t, people[:], tt.kind)()

			has := tt.before
			for round := range 20 {
				wanted := fmt.Sprintf(tt.wants, round)
				var sent [2]ownMail
				for i, who := range people {
					w.passes(ownWait)
					require.NoError(t, tt.ask(who, w, wanted))
					sent[i] = w.last(t)
					require.Equal(t, wanted, sent[i].To)
				}
				require.NotEqual(t, sent[0].ProofID, sent[1].ProofID)
				errs := ownAtOnce(
					func() error { return tt.confirm(people[0], w, wanted, sent[0]) },
					func() error { return tt.confirm(people[1], w, wanted, sent[1]) },
				)
				signinRefused(t, ownOneOf(t, errs), connect.CodeAlreadyExists, refusal.IdentifierHeld, tt.say)
				for i, who := range people {
					if errs[i] == nil {
						has[i] = wanted
					}
					assert.Equal(t, has[i], tt.field(w.shows(who, t)))
				}
			}
		})
	}
}

// ownServer is the older calls over the real parts that prove names and that keep accounts. The mails and texts, the
// provider and how a session is opened are the test's. Nobody here has a place in a company.
type ownServer struct {
	s        *Service
	accounts *account.Service
	db       *store.DB
	sessions *store.Sessions
	proved   *store.SessionProofs
	clock    atomic.Int64

	mu    sync.Mutex
	mails []ownMail
	told  []string
}

// newOwnServer returns a server and the context of a call that nobody signed in makes.
func newOwnServer(t *testing.T) (*ownServer, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t)
	w := &ownServer{db: db, sessions: store.NewSessions(db), proved: store.NewSessionProofs(db)}
	w.clock.Store(ownNow)
	log, now, late := zap.NewNop(), w.clock.Load, &ownLate{}
	w.accounts = account.New(account.Deps{
		DB: db, Users: store.NewUsers(db), Identifiers: store.NewIdentifiers(db), Marks: store.NewCredentialsUnderTenant(db),
		Passkeys: store.NewPasskeys(db), Authenticators: store.NewTotpSecrets(db), RecoveryCodes: store.NewRecoveryCodes(db),
		Resets: store.NewPasswordResetTokens(db), Visitors: store.NewVisitors(db), Renewals: store.NewRefreshTokens(db),
		Proved: w.proved, Lines: store.NewAuditEvents(db), Places: store.NewMemberships(db), Companies: store.NewTenants(db),
		Domains: store.NewDomains(db), Digests: ownKeys{},
		Events: ownRest{}, Teller: ownTeller{w: w}, Rules: ownNoCompany{}, Apps: ownApps{}, AppPasswords: ownAppPasswords{},
		Proofs: late, Ending: ownEnding{w: w}, Attaching: ownAttached{}, PublicMail: ownRest{}, Access: ownRest{},
		Policies: func(context.Context) (account.Policy, error) {
			return account.Policy{PasswordMinLength: 8, ByEmail: true, RecoveryAddresses: true}, nil
		},
		Now: now, Log: log,
	})
	attempts, sessions := store.NewProofAttempts(db), ownSessions{w: w}
	late.Service = proof.New(proof.Deps{
		Log: log, DB: db, Attempts: attempts, Accounts: w.accounts, Names: w.accounts, Sessions: sessions, Reach: sessions,
		Provers: []identity.Prover{
			ownProver{way: identity.WayEmailCode, w: w},
			ownProver{way: identity.WayPhoneCode, w: w},
			ownProver{way: identity.WayPassword, w: w},
			ownProver{way: identity.WayProvider, w: w},
		},
		Rules: ownNoCompany{}, Attached: ownAttached{}, Invitations: ownRest{}, Waiting: ownRest{}, Guardians: ownRest{},
		Events: ownRest{}, Relay: ownRest{}, PublicMail: ownRest{}, Codes: ownCodes{}, Access: ownRest{},
		Later: func(ctx context.Context, do func(context.Context)) bool { do(ctx); return true },
		Limits: func(context.Context) (proof.Limits, error) {
			return proof.Limits{
				CodeTries: ownTries, NameTries: 10, WindowMs: time.Hour.Milliseconds(), EmailAgainMs: ownWait,
				PhoneAgainMs: ownWait, RecoveryAddresses: true, CodeSignUp: true,
			}, nil
		},
		Now: now,
	})
	w.s = New(Deps{
		Log: log, DB: db, Proofs: store.NewOlderProofs(db), Attempts: attempts, Proving: ownProving{late.Service},
		Names: w.accounts, Today: ownAssured{}, Now: now,
	})
	late.older = w.s
	return w, identity.WithProject(ctx, identity.Project{ID: identity.ProjectOf(ctx).ID, Look: identity.ProjectLook{Name: "Acme"}, Ways: identity.ProjectWays{
		Allowed:      []string{identity.WayEmailCode, identity.WayPhoneCode, identity.WayPassword, identity.WayProvider},
		OwnAddresses: "any", AddressesKept: "all", MaxEmails: 5, MaxPhones: 5, MaxProviders: 5, AttachedUnusedDays: 90,
		Times: identity.Times{
			ProofSeconds: 600, OneCallSeconds: 900, ReplaySeconds: 60, ProofKeptSeconds: 86400, RecentSeconds: 900,
			NewAddressDays: 30, RecoveryHoldDays: ownHold,
		},
	}})
}

// person makes an account with a password that is known by these names, the first of them the main one, and returns the
// context of a call from a session of it that the first name opened.
func (w *ownServer) person(ctx context.Context, t *testing.T, names ...identity.Identifier) context.Context {
	t.Helper()
	made := time.UnixMilli(ownNow - 100*ownDay)
	u := identity.User{
		ID: identity.NewID(), Status: identity.StatusActive, Kind: identity.UserKindHuman, Role: "member",
		CreatedAt: made, UpdatedAt: made,
	}
	users := store.NewUsers(w.db)
	require.NoError(t, users.Insert(ctx, u))
	require.NoError(t, users.SetPassword(ctx, u.ID, "a hash that the prover never reads", false, made.UnixMilli()))
	for i := range names {
		name := &names[i]
		name.ID, name.ProjectID, name.UserID, name.IsMain = identity.NewID(), identity.ProjectOf(ctx).ID, u.ID, i == 0
		inserted, err := store.NewIdentifiers(w.db).Insert(ctx, *name)
		require.NoError(t, err)
		require.True(t, inserted)
	}
	sid, err := w.opens(ctx, u.ID, []identity.SessionProof{{
		AttemptID: identity.NewID(), IdentifierID: names[0].ID, Way: identity.WayEmailCode, ProvedAtMs: ownNow,
	}})
	require.NoError(t, err)
	return ownFrom(ctx, u.ID, sid)
}

// ownFrom returns the context of a call from a session.
func ownFrom(ctx context.Context, userID, sid string) context.Context {
	return identity.WithCaller(ctx, identity.Caller{
		UserID: userID, SID: sid, ProjectID: identity.ProjectOf(ctx).ID, Claims: identity.Claims{Kind: identity.ClaimPerson},
	})
}

// opens writes a session and what it was opened with, and returns its id.
func (w *ownServer) opens(ctx context.Context, userID string, proved []identity.SessionProof) (string, error) {
	row := store.SessionRow{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, SID: identity.NewID(), UserID: userID,
		CreatedAtMs: w.clock.Load(),
	}
	if err := w.sessions.Insert(ctx, row); err != nil {
		return "", err
	}
	return row.SID, w.gets(ctx, row.SID, proved)
}

// gets writes what a session proved.
func (w *ownServer) gets(ctx context.Context, sid string, proved []identity.SessionProof) error {
	rows := slices.Clone(proved)
	for i := range rows {
		rows[i].ProjectID, rows[i].SID = identity.ProjectOf(ctx).ID, sid
	}
	return w.proved.Insert(ctx, rows)
}

// isOpen says whether the caller's session goes on.
func (w *ownServer) isOpen(ctx context.Context, t *testing.T) bool {
	t.Helper()
	row, err := w.sessions.Get(ctx, identity.CallerOf(ctx).SID)
	require.NoError(t, err)
	require.NotNil(t, row)
	return row.RevokedAtMs == 0
}

// links adds the account 1234 at a provider to the caller's account.
func (w *ownServer) links(ctx context.Context, t *testing.T) {
	t.Helper()
	left, err := w.s.BeginProvider(ctx, "google", ownBack)
	require.NoError(t, err)
	link, err := w.s.Link(ctx, Back{
		Provider: "google", RedirectURI: ownBack, ProofID: left.ProofID, State: left.State, Code: "1234",
	})
	require.NoError(t, err)
	assert.Equal(t, "1234", link.Value)
}

// refusesHeld checks that a session which got its account back changes nothing that these calls change.
//
// Two of them hear it where the proof is begun. Before any of them runs, the gate refuses such a session every call that
// its row does not let through in a hold.
func (w *ownServer) refusesHeld(back context.Context, t *testing.T) {
	t.Helper()
	for call, err := range map[string]error{
		"RequestPhoneVerification": w.s.AskPhone(back, ownNumber),
		"RequestRecoveryEmail":     w.s.AskRecovery(back, "third@mail.example"),
	} {
		require.Error(t, err, call)
		signinRefused(t, err, connect.CodeFailedPrecondition, refusal.ProofSessionHeld, sayHold)
	}
	for _, call := range []string{
		"RequestEmailChange", "ConfirmEmailChange", "RequestPhoneVerification", "VerifyPhoneCode", "RemovePhone",
		"RequestRecoveryEmail", "VerifyRecoveryEmail", "RemoveRecoveryEmail", "LinkIdentity", "UnlinkIdentity",
	} {
		rule, has := identity.Asks[call]
		assert.True(t, has, call)
		assert.False(t, rule.Held, call)
	}
}

// ownShown is what an app shows of an account.
type ownShown struct {
	Address     string
	Number      string
	Recovery    []string
	Links       []string
	HoldUntilMs int64
}

// shows returns what an older app shows the caller of their account, and checks that a newer one shows the same.
func (w *ownServer) shows(ctx context.Context, t *testing.T) ownShown {
	t.Helper()
	u, err := w.accounts.User(ctx, identity.CallerOf(ctx).UserID)
	require.NoError(t, err)
	require.NotNil(t, u)
	r, err := w.s.Recovery(ctx)
	require.NoError(t, err)
	links, err := w.s.Links(ctx)
	require.NoError(t, err)
	byOlder := ownShown{Address: u.Email, Number: u.PhoneNumber, HoldUntilMs: r.HoldUntilMs}
	byOlder.Recovery = append(byOlder.Recovery, ownAddresses(r)...)
	for _, id := range links {
		byOlder.Links = append(byOlder.Links, id.Value)
	}

	listing, err := w.accounts.Identifiers(ctx)
	require.NoError(t, err)
	byNewer := ownShown{HoldUntilMs: listing.HoldUntilMs}
	for _, id := range listing.Identifiers {
		switch {
		case id.Kind == identity.KindEmail && id.Use == identity.ForRecovery:
			byNewer.Recovery = append(byNewer.Recovery, id.Address)
		case id.Kind == identity.KindEmail:
			assert.Empty(t, byNewer.Address, "an older app shows one address")
			byNewer.Address = id.Address
		case id.Kind == identity.KindPhone:
			assert.Empty(t, byNewer.Number, "an older app shows one number")
			byNewer.Number = id.Value
		case id.Kind == identity.KindProvider:
			byNewer.Links = append(byNewer.Links, id.Value)
		}
	}
	require.Equal(t, byNewer, byOlder)
	return byOlder
}

// neverWithout reads what people are known by, over and over, and checks that each has a name of a kind every time. What
// it returns ends that.
func (w *ownServer) neverWithout(t *testing.T, people []context.Context, kind string) (stop func()) {
	t.Helper()
	done := make(chan struct{})
	var reading sync.WaitGroup
	reading.Go(func() {
		for {
			for _, who := range people {
				ids, err := w.accounts.Of(who, identity.CallerOf(who).UserID)
				_, has := shown(ids, kind)
				if !assert.NoError(t, err) || !assert.True(t, has, "somebody is without a name for a moment") {
					return
				}
			}
			select {
			case <-done:
				return
			default:
			}
		}
	})
	return func() {
		close(done)
		reading.Wait()
	}
}

func (w *ownServer) passes(ms int64) { w.clock.Add(ms) }

// last returns the mail or text that went out last.
func (w *ownServer) last(t *testing.T) ownMail {
	t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	require.NotEmpty(t, w.mails)
	return w.mails[len(w.mails)-1]
}

// news is what people were told, each as its kind and the address it is about.
func (w *ownServer) news() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.told)
}

// ownLate is the proofs as accounts ask for them. Each of the two parts needs the other, so the proofs are filled in
// once both are there.
type ownLate struct {
	*proof.Service
	older *Service
}

func (l *ownLate) Verify(ctx context.Context, userID, sid, returnTo string) error {
	return l.older.Verify(ctx, userID, sid, returnTo)
}

// ownProving is the proofs as the older calls ask for them. None of these tests comes to a second step.
type ownProving struct{ *proof.Service }

func (p ownProving) FinishProof(ctx context.Context, f Finish) (Finished, error) {
	r, err := p.Service.FinishProof(ctx, proof.Finish(f))
	return Finished{SignedIn: r.SignedIn, User: r.User}, err
}

// ownAssured is a project that asks for no word of the app.
type ownAssured struct{ ownToday }

func (ownAssured) Assured(context.Context, string, string) error { return nil }

// ownProver proves by one way what a test says, and keeps what it would have sent.
type ownProver struct {
	way string
	w   *ownServer
}

func (p ownProver) Way() string { return p.way }

func (p ownProver) Ask(_ context.Context, a identity.ProofAttempt, st identity.Start) (identity.Asked, error) {
	switch p.way {
	case identity.WayPassword:
		return identity.Asked{Attempt: a}, nil
	case identity.WayProvider:
		page := "https://provider.example.com/authorize?state=" + url.QueryEscape("state of "+a.ID)
		return identity.Asked{Attempt: a, RedirectURL: page}, nil
	}
	p.w.mu.Lock()
	defer p.w.mu.Unlock()
	p.w.mails = append(p.w.mails, ownMail{ProofID: a.ID, To: st.Address, Use: st.Use, Way: st.Way, Page: st.Page})
	return identity.Asked{Attempt: a, Sent: &identity.CodeSent{Shown: st.Address, Digits: 6}}, nil
}

func (p ownProver) Check(_ context.Context, a identity.ProofAttempt, ans identity.Answer) (identity.Proven, error) {
	if p.way == identity.WayPassword {
		if ans.Password != ownPassword {
			return identity.Proven{}, signinNo(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong)
		}
		return identity.Proven{Way: p.way, UserID: a.UserID}, nil
	}
	if !ownRight(&a, ans) {
		return identity.Proven{}, signinNo(connect.CodeUnauthenticated, refusal.ProofAnswerWrong)
	}
	n := identity.Name{Kind: a.Kind, Value: a.Value, Source: a.Source, Address: a.Value}
	if a.Kind == identity.KindProvider {
		n.Address = "alice@mail.example"
	}
	_, n.Domain, _ = strings.Cut(n.Address, "@")
	return identity.Proven{Way: p.way, Source: a.Source, Names: []identity.Name{n}}, nil
}

// ownCodes says of every code that it could still be sent.
type ownCodes struct{}

func (ownCodes) Would(context.Context, identity.Start, identity.Name) (identity.CodeSent, error) {
	return identity.CodeSent{}, nil
}

// ownSessions keeps sessions where the real ones are, and holds one that got its account back by the real rule.
type ownSessions struct {
	identity.Sessions
	proof.Reach
	w *ownServer
}

func (s ownSessions) Open(ctx context.Context, n identity.NewSession) (identity.SignedIn, error) {
	sid, err := s.w.opens(ctx, n.UserID, n.Proved)
	if err != nil {
		return identity.SignedIn{}, err
	}
	if n.Recovers {
		if _, err := s.w.accounts.Recovered(ctx, n.Proved[0].IdentifierID); err != nil {
			return identity.SignedIn{}, err
		}
	}
	return identity.SignedIn{UserID: n.UserID, SID: sid}, nil
}

func (s ownSessions) Add(ctx context.Context, sid string, proved []identity.SessionProof, _ string) (identity.Token, error) {
	return identity.Token{}, s.w.gets(ctx, sid, proved)
}

func (ownSessions) Would(context.Context, string, []identity.SessionProof, string) (own, company identity.Missing, heldBy string, err error) {
	return nil, nil, "", nil
}

func (s ownSessions) Held(ctx context.Context, sid string) (bool, error) {
	v, err := store.NewVisitors(s.w.db).At(ctx, sid, "")
	if err != nil {
		return false, err
	}
	if v == nil {
		return false, errors.New("there is no such session")
	}
	v.Project, v.NowMs = identity.ProjectOf(ctx).Ways, s.w.clock.Load()
	return door.InHold(v.Visitor), nil
}

func (s ownSessions) User(ctx context.Context, sid string) (*identity.User, error) {
	row, err := s.w.sessions.Get(ctx, sid)
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, errors.New("there is no such session")
	}
	return s.w.accounts.User(ctx, row.UserID)
}

// ownEnding ends the sessions that are left without a proof.
type ownEnding struct {
	identity.Ending
	w *ownServer
}

func (e ownEnding) Unproved(ctx context.Context, _ string, ids []string, end identity.End) (int, error) {
	made, err := e.w.proved.DropMadeWith(ctx, ids)
	if err != nil {
		return 0, err
	}
	var over []string
	for _, session := range made {
		if !session.Left {
			over = append(over, session.SID)
		}
	}
	ended, err := e.w.sessions.End(ctx, over, end.Why, e.w.clock.Load())
	return len(ended), err
}

// ownTeller keeps what people were told, once the change they are told of is there.
type ownTeller struct {
	identity.Teller
	w *ownServer
}

func (o ownTeller) Tell(ctx context.Context, kind string, about identity.Told) error {
	store.After(ctx, func(context.Context) {
		o.w.mu.Lock()
		defer o.w.mu.Unlock()
		o.w.told = append(o.w.told, kind+" "+about.Typed)
	})
	return nil
}

// ownNoCompany is a project in which no company verified a domain.
type ownNoCompany struct{ identity.Rules }

func (ownNoCompany) Controller(context.Context, string) (*identity.Controller, error) {
	return nil, nil
}

// ownAttached is a project in which nothing is attached to an account a company made.
type ownAttached struct{ identity.Attaching }

func (ownAttached) Accounts(context.Context, string, string, string) ([]identity.AttachedLogin, error) {
	return nil, nil
}

func (ownAttached) Of(context.Context, ...string) ([]identity.AttachedLogin, error) { return nil, nil }

// ownApps is a project without apps.
type ownApps struct{ identity.Apps }

func (ownApps) Recheck(context.Context, string, string, string) (int, error) { return 0, nil }

// ownAppPasswords is a project in which nobody has a password for an app.
type ownAppPasswords struct{ identity.AppPasswords }

func (ownAppPasswords) End(context.Context, string) (int, error) { return 0, nil }

// ownRest is the other parts, which have nothing to say about these accounts: nobody is invited or waits, nobody has a
// guardian, every mail arrives, and the project lets everybody in.
type ownRest struct {
	identity.Invitations
	identity.Waiting
	identity.Guardians
	identity.Events
}

func (ownRest) Waits(context.Context, identity.Name) (bool, error)  { return false, nil }
func (ownRest) HasGuardian(context.Context, string) (bool, error)   { return false, nil }
func (ownRest) Audit(context.Context, ...identity.AuditEvent) error { return nil }
func (ownRest) Write(context.Context, ...identity.Event) error      { return nil }
func (ownRest) Unreachable(context.Context, string) (int64, error)  { return 0, nil }
func (ownRest) Sends(context.Context) (bool, error)                 { return true, nil }
func (ownRest) IsPublicEmailDomain(string) bool                     { return false }
func (ownRest) SignIn(context.Context, identity.Name) error         { return nil }
func (ownRest) Brings(context.Context, identity.Name) (bool, error) { return false, nil }
func (ownRest) SignUp(context.Context, identity.Name, bool) error   { return nil }
func (ownRest) ProvedFirst(context.Context) (bool, error)           { return false, nil }

// ownKeys is a project that keeps every address whole, and whose settings nobody changes.
type ownKeys struct{}

func (ownKeys) Digests(context.Context, string) ([]string, int32, error) {
	return nil, 0, errors.New("a project that keeps every address whole has no digest")
}

func (ownKeys) EndingKey(context.Context) (int32, error) { return 0, nil }

func (ownKeys) Hold(ctx context.Context) (context.Context, error) { return ctx, nil }
