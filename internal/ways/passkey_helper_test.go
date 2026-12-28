package ways

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"testing"

	"connectrpc.com/connect"
	"github.com/fxamacker/cbor/v2"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

const (
	passkeySite = "acme.example"
	passkeyPage = "https://login.acme.example"
	// passkeyNow is the time these tests take it to be, and passkeyLasts how long a challenge of theirs may be
	// answered.
	passkeyNow   = int64(1_800_000_000_000)
	passkeyLasts = int64(600_000)

	passkeyAAGUID = "00010203-0405-0607-0809-0a0b0c0d0e0f"
)

// What a device says beside its signature, as WebAuthn numbers it.
const (
	passkeyTouched    byte = 0x01
	passkeyHolderSeen byte = 0x04
	passkeySynced     byte = 0x08
	passkeyBackedUp   byte = 0x10
	passkeyIsNew      byte = 0x40
)

var errPasskeysDown = errors.New("it is down")

// passkeyDevice is a passkey of the test's own. It signs whatever a test wants it to say.
type passkeyDevice struct {
	key *ecdsa.PrivateKey
	id  []byte
}

// passkeySays is what one answer of a device says.
type passkeySays struct {
	challenge string
	site      string
	page      string
	handle    string
	flags     byte
	counter   uint32
}

func newPasskeyDevice(t *testing.T) passkeyDevice {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	id := make([]byte, 32)
	_, err = rand.Read(id)
	require.NoError(t, err)
	return passkeyDevice{key: key, id: id}
}

// passkeyRight is what the device of userID says where everything is right, with the holder checked.
func passkeyRight(challenge, userID string, counter uint32) passkeySays {
	return passkeySays{
		challenge: challenge, site: passkeySite, page: passkeyPage, handle: userID,
		flags: passkeyTouched | passkeyHolderSeen, counter: counter,
	}
}

func (d passkeyDevice) credential() string { return base64.RawURLEncoding.EncodeToString(d.id) }

// publicKey is the key in COSE: an ES256 key on P-256, with its two coordinates.
func (d passkeyDevice) publicKey(t *testing.T) []byte {
	t.Helper()
	point, err := d.key.PublicKey.Bytes()
	require.NoError(t, err)
	cose := append([]byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}, point[1:33]...)
	return append(append(cose, 0x22, 0x58, 0x20), point[33:]...)
}

// record is the device's passkey as it is kept for an account.
func (d passkeyDevice) record(t *testing.T, userID string) identity.PasskeyCredRecord {
	t.Helper()
	return identity.PasskeyCredRecord{
		NodeID: identity.NewID(), CredentialID: d.credential(), UserID: userID,
		PublicKey: base64.StdEncoding.EncodeToString(d.publicKey(t)),
		CreatedAt: passkeyNow - 1, LastUsedAt: passkeyNow - 1,
	}
}

func (s passkeySays) data() []byte {
	site := sha256.Sum256([]byte(s.site))
	return binary.BigEndian.AppendUint32(append(site[:], s.flags), s.counter)
}

func (s passkeySays) client(t *testing.T, kind string) []byte {
	t.Helper()
	return passkeyJSON(t, map[string]any{"type": kind, "challenge": s.challenge, "origin": s.page, "crossOrigin": false})
}

// answers signs an answer to a question, as a browser hands it over.
func (d passkeyDevice) answers(t *testing.T, s passkeySays) string {
	t.Helper()
	data, client := s.data(), s.client(t, "webauthn.get")
	clientHash := sha256.Sum256(client)
	digest := sha256.Sum256(append(data[:len(data):len(data)], clientHash[:]...))
	signature, err := ecdsa.SignASN1(rand.Reader, d.key, digest[:])
	require.NoError(t, err)
	return d.envelope(t, map[string]any{
		"authenticatorData": passkeyText(data),
		"clientDataJSON":    passkeyText(client),
		"signature":         passkeyText(signature),
		"userHandle":        passkeyText([]byte(s.handle)),
	})
}

// isMade answers the question for a new passkey.
func (d passkeyDevice) isMade(t *testing.T, s passkeySays) string {
	t.Helper()
	s.flags |= passkeyIsNew
	data := append(s.data(), 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15)
	data = append(binary.BigEndian.AppendUint16(data, uint16(len(d.id))), d.id...) // #nosec G115 -- 32.
	attestation, err := cbor.Marshal(map[string]any{
		"fmt": "none", "attStmt": map[string]any{}, "authData": append(data, d.publicKey(t)...),
	})
	require.NoError(t, err)
	return d.envelope(t, map[string]any{
		"attestationObject": passkeyText(attestation),
		"clientDataJSON":    passkeyText(s.client(t, "webauthn.create")),
		"transports":        []string{"internal", "hybrid"},
	})
}

func (d passkeyDevice) envelope(t *testing.T, response map[string]any) string {
	t.Helper()
	return string(passkeyJSON(t, map[string]any{
		"id": d.credential(), "rawId": d.credential(), "type": "public-key", "response": response,
	}))
}

func passkeyText(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func passkeyJSON(t *testing.T, v any) []byte {
	t.Helper()
	text, err := json.Marshal(v)
	require.NoError(t, err)
	return text
}

// passkeyOptions is what a browser is asked, as far as these tests look at it.
type passkeyOptions struct {
	Challenge string `json:"challenge"`
	User      struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		DisplayName string `json:"displayName"`
	} `json:"user"`
	UserVerification   string          `json:"userVerification"`
	ExcludeCredentials []passkeyChoice `json:"excludeCredentials"`
	AllowCredentials   []passkeyChoice `json:"allowCredentials"`
	RPID               string          `json:"rpId"`
}

type passkeyChoice struct {
	ID string `json:"id"`
}

func readPasskeyOptions(t *testing.T, optionsJSON string) passkeyOptions {
	t.Helper()
	var asked struct {
		PublicKey passkeyOptions `json:"publicKey"`
	}
	require.NoError(t, json.Unmarshal([]byte(optionsJSON), &asked))
	require.NotEmpty(t, asked.PublicKey.Challenge)
	return asked.PublicKey
}

// passkeyChoices are the credentials of some devices, as options name them.
func passkeyChoices(devices ...passkeyDevice) []passkeyChoice {
	var choices []passkeyChoice
	for _, d := range devices {
		choices = append(choices, passkeyChoice{ID: d.credential()})
	}
	return choices
}

// passkeyBook keeps passkeys in memory. With an err it cannot be read or written.
type passkeyBook struct {
	Credentials
	kept []identity.PasskeyCredRecord
	used []passkeyUse
	err  error
}

// passkeyUse is what was written of one answer.
type passkeyUse struct {
	credentialID string
	signCount    int64
	backedUp     bool
}

func (b *passkeyBook) Passkey(_ context.Context, credentialID string) (*identity.PasskeyCredRecord, error) {
	for _, rec := range b.kept {
		if rec.CredentialID == credentialID {
			return &rec, b.err
		}
	}
	return nil, b.err
}

func (b *passkeyBook) PasskeysOf(_ context.Context, userID string) ([]identity.PasskeyCredRecord, error) {
	var theirs []identity.PasskeyCredRecord
	for _, rec := range b.kept {
		if rec.UserID == userID {
			theirs = append(theirs, rec)
		}
	}
	return theirs, b.err
}

func (b *passkeyBook) PasskeyUsed(_ context.Context, credentialID string, signCount int64, backedUp bool) (bool, error) {
	b.used = append(b.used, passkeyUse{credentialID, signCount, backedUp})
	return b.err == nil, b.err
}

// passkeyTable keeps passkeys in the database, as an account does. With usedErr no answer can be written, and with
// addErr no new passkey.
type passkeyTable struct {
	Credentials
	rows    *store.Passkeys
	usedErr error
	addErr  error
}

func (p *passkeyTable) Passkey(ctx context.Context, credentialID string) (*identity.PasskeyCredRecord, error) {
	row, err := p.rows.ByCredential(ctx, credentialID)
	if err != nil || row == nil {
		return nil, err
	}
	rec := passkeyOfRow(*row)
	return &rec, nil
}

func (p *passkeyTable) PasskeysOf(ctx context.Context, userID string) ([]identity.PasskeyCredRecord, error) {
	rows, err := p.rows.Of(ctx, userID)
	var theirs []identity.PasskeyCredRecord
	for _, row := range rows {
		theirs = append(theirs, passkeyOfRow(row))
	}
	return theirs, err
}

func (p *passkeyTable) PasskeyUsed(ctx context.Context, credentialID string, signCount int64, backedUp bool) (bool, error) {
	if p.usedErr != nil {
		return false, p.usedErr
	}
	return p.rows.Used(ctx, credentialID, signCount, backedUp, passkeyNow)
}

func (p *passkeyTable) AddPasskey(ctx context.Context, rec identity.PasskeyCredRecord) (bool, error) {
	if p.addErr != nil {
		return false, p.addErr
	}
	return p.rows.Insert(ctx, store.Passkey{
		ID: rec.NodeID, ProjectID: identity.ProjectOf(ctx).ID, CredentialID: rec.CredentialID, UserID: rec.UserID,
		PublicKey: rec.PublicKey, SignCount: rec.SignCount, DeviceName: rec.DeviceName, AAGUID: rec.AAGUID,
		Transports: rec.Transports, CreatedAtMs: rec.CreatedAt, LastUsedAtMs: rec.LastUsedAt,
		BackupEligible: rec.BackupEligible, BackupState: rec.BackupState, Eligible: rec.ReauthenticationEligible,
	})
}

func passkeyOfRow(row store.Passkey) identity.PasskeyCredRecord {
	return identity.PasskeyCredRecord{
		NodeID: row.ID, CredentialID: row.CredentialID, UserID: row.UserID, PublicKey: row.PublicKey,
		SignCount: row.SignCount, DeviceName: row.DeviceName, AAGUID: row.AAGUID, Transports: row.Transports,
		CreatedAt: row.CreatedAtMs, LastUsedAt: row.LastUsedAtMs,
		BackupEligible: row.BackupEligible, BackupState: row.BackupState, ReauthenticationEligible: row.Eligible,
	}
}

// passkeySites are the settings of passkeys, and the host a request came to.
type passkeySites struct {
	set  PartySettings
	host string
	err  error
}

func (p *passkeySites) Party(context.Context) (set PartySettings, requestHost string, err error) {
	return p.set, p.host, p.err
}

// passkeyWorld is a Service for a project with passkeys of its own, and what a test can turn on it.
type passkeyWorld struct {
	*Service
	sites *passkeySites
	logs  *observer.ObservedLogs
	at    int64
}

func newPasskeyWorld(credentials Credentials) *passkeyWorld {
	core, logs := observer.New(zapcore.DebugLevel)
	w := &passkeyWorld{logs: logs, at: passkeyNow, sites: &passkeySites{set: PartySettings{
		Source: FromProject, Own: Party{ID: passkeySite, Name: "Acme", Origins: []string{passkeyPage}},
	}}}
	w.Service = New(Deps{Credentials: credentials, Parties: w.sites, Log: zap.New(core)})
	w.now = func() int64 { return w.at }
	return w
}

// passkeyHome is a passkeyWorld on the database, with two accounts in its project: alice and bob.
type passkeyHome struct {
	*passkeyWorld
	Ceremonies
	db         *store.DB
	table      *passkeyTable
	alice, bob string
}

// passkeyConns gives a test that uses behind connections of its own: two that wait for each other must not wait for
// those of other tests too.
func passkeyConns(c *pgxpool.Config) { c.MaxConns = 3 }

func newPasskeyHome(t *testing.T, change ...func(*pgxpool.Config)) (*passkeyHome, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t, change...)
	storetest.Accounts(ctx, t, db, 2)
	table := &passkeyTable{rows: store.NewPasskeys(db)}
	w := newPasskeyWorld(table)
	w.Challenges = store.NewPasskeyChallenges(db)
	return &passkeyHome{
		passkeyWorld: w, Ceremonies: w.Ceremonies(), db: db, table: table,
		alice: storetest.AccountID(ctx, 1), bob: storetest.AccountID(ctx, 2),
	}, passkeyProject(ctx)
}

// passkeyProject gives the project of ctx the time a proof may take.
func passkeyProject(ctx context.Context) context.Context {
	project := identity.ProjectOf(ctx)
	project.Ways.Times.ProofSeconds = passkeyLasts / 1000
	return identity.WithProject(ctx, project)
}

// has gives an account a new device, whose passkey may approve things where approves says so.
func (h *passkeyHome) has(ctx context.Context, t *testing.T, userID string, approves bool) passkeyDevice {
	t.Helper()
	d := newPasskeyDevice(t)
	rec := d.record(t, userID)
	rec.ReauthenticationEligible = approves
	added, err := h.table.AddPasskey(ctx, rec)
	require.NoError(t, err)
	require.True(t, added)
	return d
}

// row is a passkey as it is kept now, or nil.
func (h *passkeyHome) row(ctx context.Context, t *testing.T, d passkeyDevice) *store.Passkey {
	t.Helper()
	row, err := h.table.rows.ByCredential(ctx, d.credential())
	require.NoError(t, err)
	return row
}

// challenge is a challenge as it is kept, or nil once it is gone. That it ran out does not matter.
func (h *passkeyHome) challenge(ctx context.Context, t *testing.T, id string) *store.PasskeyChallenge {
	t.Helper()
	ch, err := h.Challenges.Live(ctx, identity.ProjectOf(ctx).ID, id, 0)
	require.NoError(t, err)
	return ch
}

// challenges says how many challenges the project of ctx has.
func (h *passkeyHome) challenges(ctx context.Context, t *testing.T) (n int) {
	t.Helper()
	err := h.db.QueryRow(ctx, `SELECT count(*) FROM passkey_challenges WHERE project_id = $1`, identity.ProjectOf(ctx).ID).Scan(&n)
	require.NoError(t, err)
	return n
}

// spend uses up what was proved, in a transaction of its own.
func (h *passkeyHome) spend(ctx context.Context, p identity.Proven) error {
	return h.db.InTx(ctx, p.Spend)
}

// together runs both at one moment, each in a transaction of its own, and returns what they said.
func (h *passkeyHome) together(ctx context.Context, first, second func(context.Context) error) [2]error {
	start, said := make(chan struct{}), make(chan error, 2)
	for _, do := range []func(context.Context) error{first, second} {
		go func() {
			<-start
			said <- h.db.InTx(ctx, do)
		}()
	}
	close(start)
	return [2]error{<-said, <-said}
}

// behind runs second while the transaction of first is open, where it has to wait. Then first is committed, or undone
// where undo is an error. It returns what second said. The home has to be made with passkeyConns.
func (h *passkeyHome) behind(ctx context.Context, t *testing.T, first, second func(context.Context) error, undo error) error {
	t.Helper()
	said := make(chan error, 1)
	err := h.db.InTx(ctx, func(inside context.Context) error {
		if err := first(inside); err != nil {
			return err
		}
		var holder int32
		if err := h.db.QueryRow(inside, `SELECT pg_backend_pid()`).Scan(&holder); err != nil {
			return err
		}
		go func() { said <- h.db.InTx(ctx, second) }()
		for waits := false; !waits && len(said) == 0; {
			err := h.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid)))`, holder).Scan(&waits)
			if err != nil {
				return err
			}
		}
		assert.Empty(t, said, "it waits for the first")
		return undo
	})
	require.ErrorIs(t, err, undo)
	return <-said
}

// passkeyRefused checks that an error is a refusal with this code and reason.
func passkeyRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, code, refused.Code)
	assert.Equal(t, reason, refused.Reason)
}

// passkeyNoGood checks that an error is the one refusal of a passkey's answer, which says nothing of why.
func passkeyNoGood(t *testing.T, err error) {
	t.Helper()
	passkeyRefused(t, err, connect.CodeUnauthenticated, refusal.PasskeyWrong)
	assert.EqualError(t, err, refuse(refusal.PasskeyWrong).Error())
}

// passkeyOnce checks that of two that ran together one was done and the other refused.
func passkeyOnce(t *testing.T, said [2]error) {
	t.Helper()
	if said[0] != nil {
		said[0], said[1] = said[1], said[0]
	}
	require.NoError(t, said[0])
	passkeyNoGood(t, said[1])
}

// why is what the log says about the last answer that was refused, and how loud.
func (w *passkeyWorld) why(t *testing.T) (string, zapcore.Level) {
	t.Helper()
	lines := w.logs.FilterMessage("passkey_wrong").All()
	require.NotEmpty(t, lines)
	last := lines[len(lines)-1]
	why, ok := last.ContextMap()["why"].(string)
	require.True(t, ok)
	return why, last.Level
}
