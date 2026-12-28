package account

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

const passkeysMinute = int64(60_000)

// passkeysWorld is the service of a profileWorld with sessions in the real tables, tickets, and devices that answer.
type passkeysWorld struct {
	*profileWorld
	opened     *store.Sessions
	challenges *store.PasskeyChallenges
	tickets    map[string]passkeysTicket
	// meanwhile is what happens after an answer was checked and before it is used.
	meanwhile func()
}

// newPasskeysWorld makes the service in a project of its own, in which a challenge may be answered for ten minutes and
// a proof is recent for fifteen.
func newPasskeysWorld(t *testing.T) (*passkeysWorld, context.Context) {
	t.Helper()
	w := &passkeysWorld{tickets: map[string]passkeysTicket{}}
	base, ctx := newProfileWorld(t, func(d *Deps) {
		d.Sessions, d.Ending = passkeysSessions{w: w}, passkeysEnding{w: w}
		d.Ceremonies, d.Tickets = passkeysCeremonies{w: w}, passkeysTickets{w: w}
	})
	w.profileWorld = base
	w.opened, w.challenges = store.NewSessions(base.db), store.NewPasskeyChallenges(base.db)
	return w, passkeysTimes(ctx)
}

// passkeysTimes gives the project of ctx the times a passkey needs.
func passkeysTimes(ctx context.Context) context.Context {
	project := identity.ProjectOf(ctx)
	project.Ways.Times = identity.Times{ProofSeconds: 600, RecentSeconds: 900}
	return identity.WithProject(ctx, project)
}

// signsIn adds somebody who has an address, and signed in just now with a code that was sent there. It returns a context
// for their calls.
func (w *passkeysWorld) signsIn(ctx context.Context, t *testing.T, address string) (call context.Context, userID string) {
	t.Helper()
	userID = w.person(ctx, t, identity.User{LastLoginAtMs: profileStart - profileDay})
	addressID := w.gives(ctx, t, userID, profileEmail(address, func(name *identity.Identifier) { name.IsMain = true }))
	return w.session(ctx, t, userID, identity.SessionProof{IdentifierID: addressID, Way: identity.WayEmailCode, ProvedAtMs: w.clock.Load()}), userID
}

// child adds an account that has a username and nothing that opens it, as a guardian makes one, and a ticket for its
// first passkey that is good for an hour.
func (w *passkeysWorld) child(ctx context.Context, t *testing.T, username string) (userID, ticket string) {
	t.Helper()
	userID = w.person(ctx, t, identity.User{Name: "Alice"}, profileUsername(username))
	return userID, w.ticket(ctx, t, ticketEnrolment, userID)
}

func (w *passkeysWorld) ticket(ctx context.Context, t *testing.T, purpose, userID string) string {
	t.Helper()
	carried, err := json.Marshal(userID)
	require.NoError(t, err)
	ticket, err := w.s.d.Tickets.Mint(ctx, purpose, userID, carried, time.Hour)
	require.NoError(t, err)
	return ticket
}

// session opens a session with these proofs, and returns a context for the calls made in it.
func (w *passkeysWorld) session(ctx context.Context, t *testing.T, userID string, proved ...identity.SessionProof) context.Context {
	t.Helper()
	var opened identity.SignedIn
	require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) (err error) {
		opened, err = w.s.d.Sessions.Open(ctx, identity.NewSession{UserID: userID, Proved: proved})
		return err
	}))
	return passkeysCall(ctx, opened)
}

// passkeysCall returns a context for the calls of whoever just signed in.
func passkeysCall(ctx context.Context, in identity.SignedIn) context.Context {
	return identity.WithCaller(ctx, identity.Caller{UserID: in.UserID, SID: in.SID, ProjectID: identity.ProjectOf(ctx).ID})
}

// goesOn says whether the session of a call has not ended.
func (w *passkeysWorld) goesOn(call context.Context, t *testing.T) bool {
	t.Helper()
	row, err := w.opened.Get(call, identity.CallerOf(call).SID)
	require.NoError(t, err)
	require.NotNil(t, row)
	return row.RevokedAtMs == 0
}

// add gives the caller the passkey of a device.
func (w *passkeysWorld) add(call context.Context, t *testing.T, d *passkeysDevice) ListedPasskey {
	t.Helper()
	options, challengeID, err := w.s.BeginPasskey(call, "")
	require.NoError(t, err)
	added, err := w.s.CompletePasskey(call, challengeID, d.answers(t, options), "", "")
	require.NoError(t, err)
	return added.Passkey
}

// signsInWith opens a session with the passkey of a device, as a sign-in does once the answer was checked.
func (w *passkeysWorld) signsInWith(ctx context.Context, t *testing.T, d *passkeysDevice) context.Context {
	t.Helper()
	p, err := w.s.Passkey(ctx, d.credentialID)
	require.NoError(t, err)
	require.NotNil(t, p)
	d.signCount++
	used, err := w.s.PasskeyUsed(ctx, d.credentialID, d.signCount, false)
	require.NoError(t, err)
	require.True(t, used)
	return w.session(ctx, t, p.UserID, identity.SessionProof{
		CredentialID: d.credentialID, Way: identity.WayPasskey, TwoSteps: d.checksHolder, ProvedAtMs: w.clock.Load(),
	})
}

// passkeysOf returns the credentials an account has, the newest first.
func (w *passkeysWorld) passkeysOf(ctx context.Context, t *testing.T, userID string) []string {
	t.Helper()
	have, err := w.s.PasskeysOf(ctx, userID)
	require.NoError(t, err)
	credentials := make([]string, len(have))
	for i, p := range have {
		credentials[i] = p.CredentialID
	}
	return credentials
}

// marks returns the company each marked credential of an account counts as.
func (w *passkeysWorld) marks(ctx context.Context, t *testing.T, userID string) map[string]string {
	t.Helper()
	rows, err := w.s.d.Marks.Of(ctx, userID)
	require.NoError(t, err)
	marks := map[string]string{}
	for _, row := range rows {
		marks[row.CredentialID] = row.TenantID
	}
	return marks
}

// asked says how many challenges of the project wait for an answer.
func (w *passkeysWorld) asked(ctx context.Context, t *testing.T) int {
	t.Helper()
	return profileRead[int](ctx, t, w.db, `SELECT count(*) FROM passkey_challenges WHERE project_id = $1`, identity.ProjectOf(ctx).ID)
}

func (w *passkeysWorld) status(ctx context.Context, t *testing.T, userID, status string) {
	t.Helper()
	_, err := w.db.Exec(ctx, `UPDATE users SET status = $3 WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, userID, status)
	require.NoError(t, err)
}

// passkeysAsks is what a device is asked, in place of the options a browser gets.
type passkeysAsks struct {
	Challenge string `json:"challenge"`
	Label     string `json:"label"`
	Shown     string `json:"shown"`
	Only      string `json:"only"`
}

func passkeysAsksOf(t *testing.T, optionsJSON string) passkeysAsks {
	t.Helper()
	var asks passkeysAsks
	require.NoError(t, json.Unmarshal([]byte(optionsJSON), &asks))
	return asks
}

// passkeysAnswer is what a device says, in place of what a browser sends. Nothing in it is signed: that an answer holds
// is not decided in this package.
type passkeysAnswer struct {
	Challenge     string `json:"challenge"`
	CredentialID  string `json:"credential_id"`
	SignCount     int64  `json:"sign_count"`
	CheckedHolder bool   `json:"checked_holder"`
}

// passkeysDevice is a device with one credential.
type passkeysDevice struct {
	credentialID string
	signCount    int64
	checksHolder bool
}

func newPasskeysDevice() *passkeysDevice {
	return &passkeysDevice{credentialID: identity.NewID(), checksHolder: true}
}

// answers what the options ask, whether for a new passkey or for the one it has.
func (d *passkeysDevice) answers(t *testing.T, optionsJSON string) string {
	t.Helper()
	d.signCount++
	answer, err := json.Marshal(passkeysAnswer{
		Challenge: passkeysAsksOf(t, optionsJSON).Challenge, CredentialID: d.credentialID,
		SignCount: d.signCount, CheckedHolder: d.checksHolder,
	})
	require.NoError(t, err)
	return string(answer)
}

// passkeysCeremonies asks devices and believes their answers. The challenges are real ones, so each is used up once.
type passkeysCeremonies struct{ w *passkeysWorld }

func (c passkeysCeremonies) BeginAdd(ctx context.Context, userID, label, shown string) (optionsJSON, challengeID string, err error) {
	return c.begin(ctx, store.PasskeyChallenge{UserID: userID, Type: store.ChallengeNewKey}, passkeysAsks{Label: label, Shown: shown})
}

func (c passkeysCeremonies) CheckAdd(ctx context.Context, challengeID, credentialJSON, userID, device string, approves bool) (identity.Proven, error) {
	ch, answer, err := c.check(ctx, challengeID, credentialJSON, store.PasskeyChallenge{UserID: userID, Type: store.ChallengeNewKey})
	if err != nil {
		return identity.Proven{}, err
	}
	return identity.Proven{
		Way: identity.WayPasskey, UserID: userID, CredentialID: answer.CredentialID,
		Spend: func(ctx context.Context) error {
			if err := c.spend(ctx, ch); err != nil {
				return err
			}
			p := passkeysRecord(userID, answer.CredentialID, c.w.clock.Load())
			p.DeviceName, p.ReauthenticationEligible, p.SignCount = device, approves, answer.SignCount
			added, err := c.w.s.AddPasskey(ctx, p)
			if err != nil {
				return err
			}
			if !added {
				return identity.Refuse(connect.CodeAlreadyExists, refusal.PasskeyExists, "This passkey was added before.")
			}
			return nil
		},
	}, nil
}

func (c passkeysCeremonies) BeginNamed(ctx context.Context, userID, credentialID string) (optionsJSON, challengeID string, err error) {
	return c.begin(ctx, store.PasskeyChallenge{
		UserID: userID, Type: store.ChallengeAnswer, ResourceID: credentialID,
	}, passkeysAsks{Only: credentialID})
}

func (c passkeysCeremonies) CheckNamed(ctx context.Context, challengeID, credentialJSON, userID, credentialID string) (identity.Proven, error) {
	ch, answer, err := c.check(ctx, challengeID, credentialJSON, store.PasskeyChallenge{
		UserID: userID, Type: store.ChallengeAnswer, ResourceID: credentialID,
	})
	if err != nil {
		return identity.Proven{}, err
	}
	if answer.CredentialID != credentialID || !answer.CheckedHolder {
		return identity.Proven{}, passkeysWrong()
	}
	return identity.Proven{
		Way: identity.WayPasskey, UserID: userID, CredentialID: credentialID, TwoSteps: true,
		Spend: func(ctx context.Context) error {
			if err := c.spend(ctx, ch); err != nil {
				return err
			}
			used, err := c.w.s.PasskeyUsed(ctx, credentialID, answer.SignCount, false)
			if err != nil {
				return err
			}
			if !used {
				return passkeysWrong()
			}
			return nil
		},
	}, nil
}

func (c passkeysCeremonies) begin(ctx context.Context, ch store.PasskeyChallenge, asks passkeysAsks) (optionsJSON, challengeID string, err error) {
	project := identity.ProjectOf(ctx)
	ch.ID, ch.ProjectID, ch.Challenge = identity.NewID(), project.ID, identity.NewID()
	ch.CreatedAtMs = c.w.clock.Load()
	ch.ExpiresAtMs = ch.CreatedAtMs + project.Ways.Times.ProofSeconds*1000
	if err := c.w.challenges.Insert(ctx, ch); err != nil {
		return "", "", err
	}
	asks.Challenge = ch.Challenge
	options, err := json.Marshal(asks)
	return string(options), ch.ID, err
}

// check returns the challenge and its answer where it answers what was asked.
func (c passkeysCeremonies) check(ctx context.Context, challengeID, credentialJSON string, asked store.PasskeyChallenge) (store.PasskeyChallenge, passkeysAnswer, error) {
	ch, err := c.w.challenges.Live(ctx, identity.ProjectOf(ctx).ID, challengeID, c.w.clock.Load())
	if err != nil {
		return store.PasskeyChallenge{}, passkeysAnswer{}, err
	}
	var answer passkeysAnswer
	if err := json.Unmarshal([]byte(credentialJSON), &answer); err != nil {
		return store.PasskeyChallenge{}, passkeysAnswer{}, passkeysWrong()
	}
	if ch == nil || answer.Challenge != ch.Challenge || ch.Type != asked.Type || ch.UserID != asked.UserID || ch.ResourceID != asked.ResourceID {
		return store.PasskeyChallenge{}, passkeysAnswer{}, passkeysWrong()
	}
	if c.w.meanwhile != nil {
		c.w.meanwhile()
	}
	return *ch, answer, nil
}

func (c passkeysCeremonies) spend(ctx context.Context, ch store.PasskeyChallenge) error {
	spent, err := c.w.challenges.Spend(ctx, ch, c.w.clock.Load())
	if err == nil && !spent {
		return passkeysWrong()
	}
	return err
}

func passkeysWrong() error {
	return identity.Refuse(connect.CodeUnauthenticated, refusal.PasskeyWrong, "The passkey did not answer what was asked.")
}

// passkeysRecord is a passkey that was made at a moment.
func passkeysRecord(userID, credentialID string, atMs int64) identity.PasskeyCredRecord {
	return identity.PasskeyCredRecord{
		NodeID: identity.NewID(), CredentialID: credentialID, UserID: userID, PublicKey: "the key of " + credentialID,
		CreatedAt: atMs, LastUsedAt: atMs,
	}
}

type passkeysTicket struct {
	purpose   string
	projectID string
	userID    string
	carried   json.RawMessage
	endsAtMs  int64
}

// passkeysTickets keeps the tickets it made in memory.
type passkeysTickets struct{ w *passkeysWorld }

func (k passkeysTickets) Mint(ctx context.Context, purpose, userID string, carried json.RawMessage, lasts time.Duration) (string, error) {
	ticket := identity.NewID()
	k.w.tickets[ticket] = passkeysTicket{
		purpose: purpose, projectID: identity.ProjectOf(ctx).ID, userID: userID, carried: carried,
		endsAtMs: k.w.clock.Load() + lasts.Milliseconds(),
	}
	return ticket, nil
}

func (k passkeysTickets) Read(ctx context.Context, purpose, ticket string) (userID string, carried json.RawMessage, ok bool, err error) {
	made, there := k.w.tickets[ticket]
	if !there || made.purpose != purpose || made.projectID != identity.ProjectOf(ctx).ID || made.endsAtMs <= k.w.clock.Load() {
		return "", nil, false, nil
	}
	return made.userID, made.carried, true, nil
}

// passkeysSessions opens sessions in the real tables, and judges no door.
type passkeysSessions struct {
	identity.Sessions
	w *passkeysWorld
}

func (s passkeysSessions) Open(ctx context.Context, n identity.NewSession) (identity.SignedIn, error) {
	project, sid, now := identity.ProjectOf(ctx).ID, identity.NewID(), s.w.clock.Load()
	err := s.w.opened.Insert(ctx, store.SessionRow{ID: identity.NewID(), ProjectID: project, SID: sid, UserID: n.UserID, CreatedAtMs: now})
	if err != nil {
		return identity.SignedIn{}, err
	}
	proofs := make([]identity.SessionProof, len(n.Proved))
	for i, proof := range n.Proved {
		proof.ProjectID, proof.SID, proof.AttemptID = project, sid, identity.NewID()
		proofs[i] = proof
	}
	if err := s.w.s.d.Proved.Insert(ctx, proofs); err != nil {
		return identity.SignedIn{}, err
	}
	if err := s.w.s.Seen(ctx, n.UserID, true, now); err != nil {
		return identity.SignedIn{}, err
	}
	return identity.SignedIn{
		UserID: n.UserID, SID: sid, AccessToken: "the access of " + sid, RefreshToken: "the renewal of " + sid, ExpiresIn: 900,
	}, nil
}

// passkeysEnding ends sessions in the real tables.
type passkeysEnding struct {
	Ending
	w *passkeysWorld
}

func (e passkeysEnding) Unproved(ctx context.Context, _ string, ids []string, end identity.End) (int, error) {
	lost, err := e.w.s.d.Proved.DropMadeWith(ctx, ids)
	if err != nil {
		return 0, err
	}
	var over []string
	for _, session := range lost {
		if !session.Left {
			over = append(over, session.SID)
		}
	}
	ended, err := e.w.opened.End(ctx, over, end.Why, e.w.clock.Load())
	return len(ended), err
}
