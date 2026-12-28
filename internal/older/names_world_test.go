package older

import (
	"cmp"
	"context"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/emailaddr"
)

const (
	ownNow = int64(1_800_000_000_000)
	ownDay = int64(24 * 60 * 60 * 1000)
	// ownWait is how long the project lets a person wait for the next mail or text, and ownOpen how long a proof takes
	// an answer.
	ownWait = int64(60 * 1000)
	ownOpen = int64(15 * 60 * 1000)
	// ownTries is how many wrong answers end a proof, and how many wrong passwords an account.
	ownTries = 5

	ownPassword = "correct horse battery"
	ownPage     = "https://app.example.com/welcome"
	ownBack     = "https://app.example.com/back"

	ownAlice   = "alice@acme.example"
	ownNew     = "alice@new.example"
	ownNumber  = "+15550100"
	ownAnother = "+15550101"
)

// ownWorld is what the calls about one's own names find around them. Accounts, names and proofs are rows of the test
// database. It proves names and changes accounts as the parts that own those do, as far as an older call can see.
type ownWorld struct {
	s        *Service
	db       *store.DB
	attempts *store.ProofAttempts
	ids      *store.Identifiers
	users    *store.Users
	clock    atomic.Int64

	// What a test sets before it calls. The keys of refuses are ways to prove, of places the identifiers a place in a
	// company hangs on, of companies the domains whose addresses are no way in of a person's own, and of opened the
	// sessions, each with the identifier that opened it.
	refuses   map[string]error
	places    map[string]bool
	companies map[string]bool
	opened    map[string]string
	kept      func(identity.Name) []identity.Name
	most      int
	heldUntil int64
	down      error
	addFails  error
	offFails  error

	mu    sync.Mutex
	mails []ownMail
	ended []string
	wrong int
}

// ownMail is a mail or a text that went out. Its code and its link belong to the proof it was sent for.
type ownMail struct {
	ProofID  string
	To       string
	Use      string
	Way      string
	Page     string
	ReturnTo string
	Language string
}

func (m ownMail) code() string { return "code of " + m.ProofID }
func (m ownMail) link() string { return "link of " + m.ProofID }

// newOwnWorld returns a world and the context of a call that nobody signed in makes.
func newOwnWorld(t *testing.T) (*ownWorld, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t)
	w := &ownWorld{
		db: db, attempts: store.NewProofAttempts(db), ids: store.NewIdentifiers(db), users: store.NewUsers(db),
		refuses: map[string]error{}, places: map[string]bool{}, companies: map[string]bool{}, opened: map[string]string{},
		most: 5,
	}
	w.clock.Store(ownNow)
	w.s = New(Deps{
		DB: db, Proofs: store.NewOlderProofs(db), Attempts: w.attempts, Proving: w, Names: w, Today: ownToday{}, Now: w.clock.Load,
	})
	return w, ctx
}

// ownToday is what the project has set for the older calls.
type ownToday struct{ Today }

func (ownToday) Returns(_ context.Context, returnTo string) error {
	if returnTo == ownPage {
		return nil
	}
	return signinNo(connect.CodeInvalidArgument, refusal.ReturnNotAllowed)
}

func (w *ownWorld) StartProof(ctx context.Context, st identity.Start) (identity.Asked, error) {
	if err := w.refuses[st.Way]; err != nil {
		return identity.Asked{}, err
	}
	now, caller := w.clock.Load(), identity.CallerOf(ctx)
	a := identity.ProofAttempt{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, Use: st.Use, Way: st.Way, Language: st.Language,
		CreatedAtMs: now, ExpiresAtMs: now + ownOpen,
	}
	if st.Use != identity.ProofSignIn {
		a.UserID, a.SID = caller.UserID, caller.SID
	}
	if st.Way == identity.WayProvider {
		a.Kind, a.Source = identity.KindProvider, st.Provider
		page := "https://provider.example.com/authorize?state=" + url.QueryEscape("state of "+a.ID)
		return identity.Asked{Attempt: a, RedirectURL: page}, w.attempts.Insert(ctx, a)
	}
	n, err := w.subject(ctx, st)
	if err != nil {
		return identity.Asked{}, err
	}
	recent, err := w.attempts.Recent(ctx, a.ProjectID, st.Way, []identity.Name{n}, now-ownWait)
	if err != nil {
		return identity.Asked{}, err
	}
	if recent.LastAskedAtMs > 0 {
		return identity.Asked{}, signinNo(connect.CodeResourceExhausted, refusal.ProofAskedTooSoon)
	}
	a.Kind, a.Value, a.Source = n.Kind, n.Value, n.Source
	if err := w.attempts.Insert(ctx, a); err != nil {
		return identity.Asked{}, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.mails = append(w.mails, ownMail{
		ProofID: a.ID, To: n.Address, Use: st.Use, Way: st.Way, Page: st.Page, ReturnTo: st.RedirectURI, Language: st.Language,
	})
	return identity.Asked{Attempt: a}, nil
}

// subject is the name a proof is asked for: one of the caller's own by its id, or what was typed.
func (w *ownWorld) subject(ctx context.Context, st identity.Start) (identity.Name, error) {
	if st.IdentifierID == "" {
		kind := identity.KindEmail
		if st.Way == identity.WayPhoneCode {
			kind = identity.KindPhone
		}
		return w.Typed(ctx, kind, st.Address)
	}
	id, err := w.ids.ByID(ctx, identity.CallerOf(ctx).UserID, st.IdentifierID)
	if err != nil {
		return identity.Name{}, err
	}
	if id == nil {
		return identity.Name{}, signinNo(connect.CodeNotFound, refusal.ProofIdentifierUnknown)
	}
	return ownNameOf(*id), nil
}

func (w *ownWorld) FinishProof(ctx context.Context, f Finish) (Finished, error) {
	if f.Start != nil {
		return Finished{}, w.password(f.Answer.Password)
	}
	now, sid := w.clock.Load(), identity.CallerOf(ctx).SID
	a, err := w.attempts.Get(ctx, identity.ProjectOf(ctx).ID, f.ProofID)
	switch {
	case err != nil:
		return Finished{}, err
	case a == nil:
		return Finished{}, signinNo(connect.CodeUnauthenticated, refusal.ProofNotFound)
	case a.Use != identity.ProofSignIn && a.SID != sid:
		return Finished{}, signinNo(connect.CodeUnauthenticated, refusal.ProofOfAnotherSession)
	case a.ExpiresAtMs <= now:
		return Finished{}, signinNo(connect.CodeUnauthenticated, refusal.ProofExpired)
	case !ownRight(a, f.Answer):
		if _, err := w.attempts.Wrong(ctx, a.ProjectID, a.ID, ownTries, now); err != nil {
			return Finished{}, err
		}
		return Finished{}, signinNo(connect.CodeUnauthenticated, refusal.ProofAnswerWrong)
	}
	a.ProvedAtMs, a.ExpiresAtMs = now, now+ownOpen
	proved, err := w.attempts.Prove(ctx, *a, now)
	if err != nil {
		return Finished{}, err
	}
	if !proved {
		return Finished{}, signinNo(connect.CodeUnauthenticated, refusal.ProofUsed)
	}
	if a.Use == identity.ProofOneCall {
		return Finished{}, nil
	}
	return w.opens(ctx, *a)
}

// ownRight says whether an answer is the one that belongs to a proof. A provider's names the account there.
func ownRight(a *identity.ProofAttempt, ans identity.Answer) bool {
	if ans.Redirect != nil {
		a.Value = ans.Redirect.Code
		return ans.Redirect.State == "state of "+a.ID
	}
	sent := ownMail{ProofID: a.ID}
	return ans.Code == sent.code() || ans.LinkSecret == sent.link()
}

// opens marks the name of a proof as proved, and signs its holder in where the proof was for that.
func (w *ownWorld) opens(ctx context.Context, a identity.ProofAttempt) (Finished, error) {
	holders, err := w.ids.Holders(ctx, []identity.Name{{Kind: a.Kind, Value: a.Value, Source: a.Source}}, false)
	if err != nil || len(holders) == 0 {
		return Finished{}, err
	}
	if _, err := w.ids.Prove(ctx, holders[0].ID, a.ProvedAtMs, a.ProvedAtMs); err != nil || a.Use == identity.ProofSession {
		return Finished{}, err
	}
	u, err := w.users.Get(ctx, holders[0].UserID)
	if err != nil {
		return Finished{}, err
	}
	return Finished{SignedIn: &identity.SignedIn{UserID: u.ID, SID: "a new session"}, User: u}, nil
}

// password compares a password, and counts a wrong one. After too many even the right one is refused.
func (w *ownWorld) password(typed string) error {
	if err := w.refuses[identity.WayPassword]; err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.wrong >= ownTries {
		return signinNo(connect.CodeResourceExhausted, refusal.ProofTooManyGuesses)
	}
	if typed != ownPassword {
		w.wrong++
		return signinNo(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong)
	}
	return nil
}

func (w *ownWorld) Typed(_ context.Context, kind, typed string) (identity.Name, error) {
	shown := strings.ToLower(strings.ReplaceAll(typed, " ", ""))
	if kind == identity.KindPhone {
		if len(shown) < 9 || shown[0] != '+' {
			return identity.Name{}, signinNo(connect.CodeInvalidArgument, refusal.IdentifierInvalid)
		}
		return identity.Name{Kind: kind, Value: shown, Address: shown}, nil
	}
	_, domain, has := strings.Cut(shown, "@")
	if !has || domain == "" {
		return identity.Name{}, signinNo(connect.CodeInvalidArgument, refusal.IdentifierInvalid)
	}
	return identity.Name{Kind: kind, Value: emailaddr.Canonicalize(shown), Address: shown, Domain: domain}, nil
}

func (w *ownWorld) Kept(_ context.Context, n identity.Name) ([]identity.Name, error) {
	if w.kept != nil {
		return w.kept(n), nil
	}
	return []identity.Name{n}, nil
}

func (w *ownWorld) Of(ctx context.Context, userID string) ([]identity.Identifier, error) {
	if w.down != nil {
		return nil, w.down
	}
	return w.ids.Of(ctx, userID)
}

func (w *ownWorld) User(ctx context.Context, userID string) (*identity.User, error) {
	if w.down != nil {
		return nil, w.down
	}
	return w.users.Get(ctx, userID)
}

func (w *ownWorld) HoldUntil(context.Context, string) (int64, error) { return w.heldUntil, w.down }

func (w *ownWorld) AddIdentifier(ctx context.Context, proofID, use string, main bool) (identity.Identifier, error) {
	return w.addFor(ctx, proofID, use, main, "")
}

func (w *ownWorld) ReplaceIdentifier(ctx context.Context, proofID, use string, main bool, goesID string) (identity.Identifier, error) {
	var added identity.Identifier
	err := w.db.InTx(ctx, func(ctx context.Context) (err error) {
		if added, err = w.addFor(ctx, proofID, use, main, goesID); err != nil || added.ID == goesID {
			return err
		}
		return w.RemoveIdentifier(ctx, goesID)
	})
	return added, err
}

func (w *ownWorld) addFor(ctx context.Context, proofID, use string, main bool, goesID string) (identity.Identifier, error) {
	if w.addFails != nil {
		return identity.Identifier{}, w.addFails
	}
	var added identity.Identifier
	err := w.db.InTx(ctx, func(ctx context.Context) error {
		caller, project := identity.CallerOf(ctx), identity.ProjectOf(ctx).ID
		if _, err := w.users.Lock(ctx, caller.UserID); err != nil {
			return err
		}
		a, err := w.attempts.Get(ctx, project, proofID)
		if err != nil {
			return err
		}
		if a == nil || a.Use != identity.ProofOneCall || a.UserID != caller.UserID || a.SID != caller.SID {
			return signinNo(connect.CodeNotFound, refusal.ProofNotFound)
		}
		used, err := w.attempts.Use(ctx, project, []string{a.ID}, caller.UserID, caller.SID, w.clock.Load())
		if err != nil {
			return err
		}
		if used == 0 {
			return signinNo(connect.CodeNotFound, refusal.ProofNotFound)
		}
		added, err = w.adds(ctx, *a, use, goesID)
		if err != nil || !main || added.IsMain {
			return err
		}
		added.IsMain = true
		return w.ids.MakeMain(ctx, caller.UserID, added.ID)
	})
	return added, err
}

// adds gives the caller's account the name of a proof. One it has already is brought up to date, one that somebody
// typed and never proved leaves them, and one that somebody proved stays theirs.
func (w *ownWorld) adds(ctx context.Context, a identity.ProofAttempt, use, goesID string) (identity.Identifier, error) {
	now, userID := w.clock.Load(), identity.CallerOf(ctx).UserID
	holders, err := w.ids.Holders(ctx, []identity.Name{{Kind: a.Kind, Value: a.Value, Source: a.Source}}, true)
	if err != nil {
		return identity.Identifier{}, err
	}
	for _, id := range holders {
		switch {
		case id.UserID == userID:
			return w.renewed(ctx, id, use)
		case id.State != identity.IdentifierUnproved:
			return identity.Identifier{}, signinNo(connect.CodeAlreadyExists, refusal.IdentifierHeld)
		}
		if _, err := w.ids.End(ctx, []string{id.ID}, "", "", now); err != nil {
			return identity.Identifier{}, err
		}
	}
	ids, err := w.ids.Of(ctx, userID)
	if err != nil {
		return identity.Identifier{}, err
	}
	if len(slices.DeleteFunc(ids, func(id identity.Identifier) bool { return id.Kind != a.Kind || id.ID == goesID })) >= w.most {
		return identity.Identifier{}, signinNo(connect.CodeResourceExhausted, refusal.IdentifierTooMany)
	}
	id := identity.Identifier{
		ID: identity.NewID(), ProjectID: a.ProjectID, UserID: userID, Kind: a.Kind, Value: a.Value, Source: a.Source,
		Use: use, State: identity.IdentifierActive, AddedAtMs: now, ProvedAtMs: now,
	}
	switch a.Kind {
	case identity.KindEmail:
		id.Address = a.Value
	case identity.KindProvider:
		id.Address = "alice@mail.example"
	}
	if _, domain, has := strings.Cut(id.Address, "@"); has {
		id.Domain = domain
	}
	inserted, err := w.ids.Insert(ctx, id)
	if err != nil {
		return identity.Identifier{}, err
	}
	if !inserted {
		return identity.Identifier{}, signinNo(connect.CodeAlreadyExists, refusal.IdentifierHeld)
	}
	return id, nil
}

// renewed proves a name the account has once more. One that only got the account back signs in from then on, where it
// was proved for that.
func (w *ownWorld) renewed(ctx context.Context, id identity.Identifier, use string) (identity.Identifier, error) {
	now := w.clock.Load()
	if use == identity.ForSignIn && id.Use != use {
		if err := w.ids.Change(ctx, id.ID, store.IdentifierChange{Use: &use}); err != nil {
			return identity.Identifier{}, err
		}
		id.Use = use
	}
	_, err := w.ids.Prove(ctx, id.ID, now, now)
	return id, err
}

func (w *ownWorld) RemoveIdentifier(ctx context.Context, identifierID string) error {
	if w.offFails != nil {
		return w.offFails
	}
	return w.db.InTx(ctx, func(ctx context.Context) error {
		userID, now := identity.CallerOf(ctx).UserID, w.clock.Load()
		if _, err := w.users.Lock(ctx, userID); err != nil {
			return err
		}
		id, err := w.ids.ByID(ctx, userID, identifierID)
		if err != nil {
			return err
		}
		if id == nil {
			ended, err := w.ids.Ended(ctx, userID, identifierID)
			if err != nil || ended != nil {
				return err
			}
			return signinNo(connect.CodeNotFound, refusal.IdentifierUnknown)
		}
		if err := w.mayGo(ctx, *id); err != nil {
			return err
		}
		if _, err := w.ids.End(ctx, []string{id.ID}, "", "", now); err != nil {
			return err
		}
		if _, err := w.attempts.Void(ctx, id.ProjectID, []identity.Name{ownNameOf(*id)}, now); err != nil {
			return err
		}
		store.After(ctx, func(context.Context) { w.ends(id.ID) })
		return nil
	})
}

// mayGo refuses to take a name off that a place hangs on, or that is the last way in of the person's own.
func (w *ownWorld) mayGo(ctx context.Context, id identity.Identifier) error {
	if w.places[ownPlain(id.ID)] {
		return signinNo(connect.CodeFailedPrecondition, refusal.IdentifierHoldsPlace)
	}
	ids, err := w.ids.Of(ctx, id.UserID)
	if err != nil {
		return err
	}
	if id.Use == identity.ForSignIn && !slices.ContainsFunc(ids, func(other identity.Identifier) bool {
		return other.ID != id.ID && other.Use == identity.ForSignIn && other.State == identity.IdentifierActive &&
			!w.companies[other.Domain]
	}) {
		return signinNo(connect.CodeFailedPrecondition, refusal.IdentifierLastWay)
	}
	return nil
}

// ends notes the sessions that a name which left its account had opened.
func (w *ownWorld) ends(identifierID string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for sid, by := range w.opened {
		if by == ownPlain(identifierID) {
			w.ended = append(w.ended, sid)
		}
	}
}

func ownNameOf(id identity.Identifier) identity.Name {
	return identity.Name{Kind: id.Kind, Value: id.Value, Source: id.Source, Address: id.Address, Domain: id.Domain}
}

// person makes an account that is known by these names, added in this order. The first that is no account at a provider
// is the main one.
func (w *ownWorld) person(ctx context.Context, t *testing.T, names ...identity.Identifier) string {
	t.Helper()
	return w.humanOf(ctx, t, identity.User{}, names...)
}

// humanOf makes an account of which a test says more than its names.
func (w *ownWorld) humanOf(ctx context.Context, t *testing.T, u identity.User, names ...identity.Identifier) string {
	t.Helper()
	made := time.UnixMilli(ownNow - 100*ownDay)
	u.ID, u.Status, u.Kind, u.Role = identity.NewID(), identity.StatusActive, identity.UserKindHuman, "member"
	u.CreatedAt, u.UpdatedAt = made, made
	require.NoError(t, w.users.Insert(ctx, u))
	hasMain := false
	for n, name := range names {
		if !hasMain && name.Use == identity.ForSignIn && name.Kind != identity.KindProvider {
			name.IsMain, hasMain = true, true
		}
		name.AddedAtMs += int64(n)
		w.gives(ctx, t, u.ID, name)
	}
	return u.ID
}

// gives puts a name on an account.
func (w *ownWorld) gives(ctx context.Context, t *testing.T, userID string, name identity.Identifier) {
	t.Helper()
	if name.ID != "" {
		// An id is one over all projects, and the tests share a database.
		name.ID = identity.ProjectOf(ctx).ID + "/" + name.ID
	}
	name.ID, name.ProjectID, name.UserID = cmp.Or(name.ID, identity.NewID()), identity.ProjectOf(ctx).ID, userID
	inserted, err := w.ids.Insert(ctx, name)
	require.NoError(t, err)
	require.True(t, inserted)
}

// session returns the context of a call from a new session of an account.
func (w *ownWorld) session(ctx context.Context, userID string) context.Context {
	return identity.WithCaller(ctx, identity.Caller{
		UserID: userID, SID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, Language: "de",
		Claims: identity.Claims{Kind: identity.ClaimPerson},
	})
}

// ownNameless returns the context of a call from the session of an account that has no name yet.
func ownNameless(ctx context.Context) context.Context {
	caller := identity.CallerOf(ctx)
	caller.Claims.Kind = identity.ClaimAnonymous
	return identity.WithCaller(ctx, caller)
}

// ownName is a name that was proved when it was added, a hundred days ago.
func ownName(name identity.Identifier, change []func(*identity.Identifier)) identity.Identifier {
	name.Use, name.State = identity.ForSignIn, identity.IdentifierActive
	name.AddedAtMs, name.ProvedAtMs = ownNow-100*ownDay, ownNow-100*ownDay
	if _, domain, has := strings.Cut(name.Address, "@"); has {
		name.Domain = domain
	}
	for _, c := range change {
		c(&name)
	}
	return name
}

func ownEmail(address string, change ...func(*identity.Identifier)) identity.Identifier {
	return ownName(identity.Identifier{Kind: identity.KindEmail, Value: address, Address: address}, change)
}

func ownPhone(number string, change ...func(*identity.Identifier)) identity.Identifier {
	return ownName(identity.Identifier{Kind: identity.KindPhone, Value: number}, change)
}

func ownUsername(name string) identity.Identifier {
	return ownName(identity.Identifier{Kind: identity.KindUsername, Value: name}, nil)
}

func ownAccountAt(provider, there string, change ...func(*identity.Identifier)) identity.Identifier {
	return ownName(identity.Identifier{
		Kind: identity.KindProvider, Source: provider, Value: there, Address: "alice@mail.example",
	}, change)
}

func ownID(id string) func(*identity.Identifier) {
	return func(name *identity.Identifier) { name.ID = id }
}

// ownPlain is the id a test gave a name, without the project that gives put before it.
func ownPlain(id string) string { return id[strings.LastIndex(id, "/")+1:] }

func ownState(state string) func(*identity.Identifier) {
	return func(name *identity.Identifier) { name.State = state }
}

func ownUnproved(name *identity.Identifier) {
	name.State, name.ProvedAtMs = identity.IdentifierUnproved, 0
}

func ownRecovery(name *identity.Identifier) { name.Use = identity.ForRecovery }

// has tells what an account is known by, the main name first and then in the order they were added.
func (w *ownWorld) has(ctx context.Context, t *testing.T, userID string) []string {
	t.Helper()
	ids, err := w.ids.Of(ctx, userID)
	require.NoError(t, err)
	names := []string{}
	for _, id := range ids {
		name := cmp.Or(id.Source, id.Kind) + " " + id.Value
		if id.IsMain {
			name += " main"
		}
		if id.Use == identity.ForRecovery {
			name += " recovery"
		}
		if id.State != identity.IdentifierActive {
			name += " " + id.State
		}
		names = append(names, name)
	}
	return names
}

// passes lets some milliseconds go by.
func (w *ownWorld) passes(ms int64) { w.clock.Add(ms) }

// last returns the mail or text that went out last.
func (w *ownWorld) last(t *testing.T) ownMail {
	t.Helper()
	require.NotEmpty(t, w.mails)
	return w.mails[len(w.mails)-1]
}

// proof makes a proof for one call that the caller's session finished a moment ago, and returns its id.
func (w *ownWorld) proof(ctx context.Context, t *testing.T, n identity.Name) string {
	t.Helper()
	now, caller := w.clock.Load(), identity.CallerOf(ctx)
	a := identity.ProofAttempt{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, Use: identity.ProofOneCall, Way: identity.WayEmailCode,
		UserID: caller.UserID, SID: caller.SID, Kind: n.Kind, Value: n.Value, Source: n.Source,
		CreatedAtMs: now, ExpiresAtMs: now + ownOpen, ProvedAtMs: now,
	}
	require.NoError(t, w.attempts.Insert(ctx, a))
	return a.ID
}

// used says whether a proof opened something.
func (w *ownWorld) used(ctx context.Context, t *testing.T, proofID string) bool {
	t.Helper()
	a, err := w.attempts.Get(ctx, identity.ProjectOf(ctx).ID, proofID)
	require.NoError(t, err)
	require.NotNil(t, a)
	return a.UsedAtMs > 0
}

// ownAtOnce runs two calls at one moment and returns their errors.
func ownAtOnce(first, second func() error) [2]error {
	var errs [2]error
	var ready, done sync.WaitGroup
	ready.Add(len(errs))
	for i, do := range []func() error{first, second} {
		done.Go(func() {
			ready.Done()
			ready.Wait()
			errs[i] = do()
		})
	}
	done.Wait()
	return errs
}

// ownOneOf checks that one of two calls did what it was asked for, and returns why the other did not.
func ownOneOf(t *testing.T, errs [2]error) error {
	t.Helper()
	if errs[0] != nil {
		errs[0], errs[1] = errs[1], errs[0]
	}
	require.NoError(t, errs[0])
	require.Error(t, errs[1])
	return errs[1]
}
