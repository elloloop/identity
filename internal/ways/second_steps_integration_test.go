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
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/secretcrypto"
)

// errAuthenticatorUndone ends a transaction that something after the spend refused.
var errAuthenticatorUndone = errors.New("the sign-in failed later on")

// authenticatorStores answers for the second steps and passkeys of accounts from their tables.
type authenticatorStores struct {
	Credentials
	secrets  *store.TotpSecrets
	codes    *store.RecoveryCodes
	passkeys *store.Passkeys
}

func (a authenticatorStores) Authenticator(ctx context.Context, userID string) (*identity.TotpCredRecord, error) {
	row, err := a.secrets.Of(ctx, userID, true)
	if err != nil || row == nil {
		return nil, err
	}
	return &identity.TotpCredRecord{NodeID: row.ID, UserID: row.UserID, SecretEncrypted: row.SecretEncrypted, Verified: true}, nil
}

func (a authenticatorStores) AuthenticatorUsed(ctx context.Context, userID, id string, stepStartMs int64) (bool, error) {
	return a.secrets.Used(ctx, userID, id, stepStartMs)
}

func (a authenticatorStores) SpendRecoveryCode(ctx context.Context, userID, hash string) (bool, error) {
	return a.codes.Spend(ctx, userID, hash, authenticatorNow.UnixMilli())
}

func (a authenticatorStores) Passkey(ctx context.Context, credentialID string) (*identity.PasskeyCredRecord, error) {
	row, err := a.passkeys.ByCredential(ctx, credentialID)
	if err != nil || row == nil {
		return nil, err
	}
	return &identity.PasskeyCredRecord{
		NodeID: row.ID, CredentialID: row.CredentialID, UserID: row.UserID, PublicKey: row.PublicKey, SignCount: row.SignCount,
	}, nil
}

func (a authenticatorStores) PasskeyUsed(ctx context.Context, credentialID string, signCount int64, backedUp bool) (bool, error) {
	return a.passkeys.Used(ctx, credentialID, signCount, backedUp, authenticatorNow.UnixMilli())
}

// authenticatorParties is a project with a relying party of its own.
type authenticatorParties struct{}

func (authenticatorParties) Party(context.Context) (set PartySettings, requestHost string, err error) {
	return PartySettings{
		Source: FromProject,
		Own:    Party{ID: "example.com", Name: "Acme", Origins: []string{"https://example.com"}},
	}, "example.com", nil
}

// authenticatorWorld is a project in a real database. Alice and Bob each have an authenticator, and Alice a recovery
// code.
type authenticatorWorld struct {
	*Service
	db         *store.DB
	alice, bob string
}

func newAuthenticatorWorld(t *testing.T) (*authenticatorWorld, context.Context) {
	t.Helper()
	// A test holds two transactions open and looks at them from a third connection.
	db, ctx := storetest.New(t, func(c *pgxpool.Config) { c.MaxConns = 4 })
	storetest.Accounts(ctx, t, db, 2)
	stores := authenticatorStores{secrets: store.NewTotpSecrets(db), codes: store.NewRecoveryCodes(db), passkeys: store.NewPasskeys(db)}
	w := &authenticatorWorld{db: db, alice: storetest.AccountID(ctx, 1), bob: storetest.AccountID(ctx, 2)}
	w.Service = New(Deps{
		DB: db, Credentials: stores, Parties: authenticatorParties{}, SecretKey: authenticatorKey(), Pepper: recoveryPepper(),
	})
	w.now = authenticatorNow.UnixMilli

	setUpAt := authenticatorNow.Add(-time.Hour).UnixMilli()
	for userID, secret := range map[string]string{w.alice: authenticatorOfAlice, w.bob: authenticatorOfBob} {
		encrypted, err := secretcrypto.Encrypt(secret, authenticatorKey())
		require.NoError(t, err)
		row := store.TotpSecret{
			ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: userID, SecretEncrypted: encrypted, CreatedAtMs: setUpAt,
		}
		require.NoError(t, stores.secrets.Begin(ctx, row))
		finished, err := stores.secrets.Finish(ctx, userID, row.ID, setUpAt)
		require.NoError(t, err)
		require.True(t, finished)
	}
	require.NoError(t, stores.codes.Replace(ctx, w.alice, []string{recoveryDigest(t, recoveryOfAlice)}, setUpAt))
	return w, ctx
}

// checking returns a Check of one answer to a prover, for an attempt of an account's further step.
func (w *authenticatorWorld) checking(t *testing.T, p identity.Prover, userID, typed string) func(ctx context.Context) (identity.Proven, error) {
	t.Helper()
	attempt := authenticatorAttempt(t, p.Way(), userID)
	return func(ctx context.Context) (identity.Proven, error) {
		return p.Check(ctx, attempt, identity.Answer{Code: typed})
	}
}

// finishing checks an answer and spends it in a transaction, which then ends with undo.
func (w *authenticatorWorld) finishing(ctx context.Context, t *testing.T, check func(ctx context.Context) (identity.Proven, error), undo error) error {
	t.Helper()
	proven, err := check(ctx)
	require.NoError(t, err)
	return w.db.InTx(ctx, func(ctx context.Context) error {
		if err := proven.Spend(ctx); err != nil {
			return err
		}
		return undo
	})
}

// inTurn checks two answers and spends them with authenticatorInTurn.
func (w *authenticatorWorld) inTurn(ctx context.Context, t *testing.T, first, second func(ctx context.Context) (identity.Proven, error), undo error) error {
	t.Helper()
	one, err := first(ctx)
	require.NoError(t, err)
	other, err := second(ctx)
	require.NoError(t, err)
	return authenticatorInTurn(ctx, t, w.db, one.Spend, other.Spend, undo)
}

// authenticatorInTurn spends the first of two in a transaction and the second in another while that is open. It ends
// the first with undo once the second waits for it, and returns how the second ended.
func authenticatorInTurn(ctx context.Context, t *testing.T, db *store.DB, first, second func(ctx context.Context) error, undo error) error {
	t.Helper()
	after := make(chan error, 1)
	err := db.InTx(ctx, func(inside context.Context) error {
		if err := first(inside); err != nil {
			return err
		}
		var pid int32
		if err := db.QueryRow(inside, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
			return err
		}
		go func() { after <- db.InTx(ctx, second) }()
		for waits := false; !waits && len(after) == 0; {
			err := db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid)))`, pid).Scan(&waits)
			if err != nil {
				return err
			}
		}
		assert.Empty(t, after, "the second waits for the first")
		return undo
	})
	require.ErrorIs(t, err, undo)
	return <-after
}

// atOnce runs one check in two transactions, holds both until both have checked, and lets them go. It returns how each
// ended.
func (w *authenticatorWorld) atOnce(ctx context.Context, check func(ctx context.Context) (identity.Proven, error)) [2]error {
	var errs [2]error
	var checked, done sync.WaitGroup
	release := make(chan struct{})
	checked.Add(len(errs))
	for i := range errs {
		done.Go(func() {
			passed := sync.OnceFunc(checked.Done)
			defer passed()
			errs[i] = w.db.InTx(ctx, func(ctx context.Context) error {
				proven, err := check(ctx)
				passed()
				<-release
				if err != nil {
					return err
				}
				return proven.Spend(ctx)
			})
		})
	}
	checked.Wait()
	close(release)
	done.Wait()
	return errs
}

// requireOneOf checks that one of two transactions was committed and the other refused.
func (w *authenticatorWorld) requireOneOf(t *testing.T, errs [2]error, reason refusal.Reason) {
	t.Helper()
	if errs[0] == nil {
		errs[0], errs[1] = errs[1], errs[0]
	}
	authenticatorRefusal(t, errs[0], connect.CodeUnauthenticated, reason)
	require.NoError(t, errs[1])
}

// lastStep is the half minute of the last code an account's authenticator gave.
func (w *authenticatorWorld) lastStep(ctx context.Context, t *testing.T, userID string) int64 {
	t.Helper()
	row, err := store.NewTotpSecrets(w.db).Of(ctx, userID, true)
	require.NoError(t, err)
	require.NotNil(t, row)
	return row.LastUsedAtMs / 30_000
}

// codesLeft is how many unused recovery codes an account has.
func (w *authenticatorWorld) codesLeft(ctx context.Context, t *testing.T, userID string) int {
	t.Helper()
	left, err := store.NewRecoveryCodes(w.db).Left(ctx, userID)
	require.NoError(t, err)
	return left
}

// breakRecoveryCodes makes every write to a recovery code of the project fail, until the function it returns is
// called. Other tests share the table.
func (w *authenticatorWorld) breakRecoveryCodes(ctx context.Context, t *testing.T) (mend func()) {
	t.Helper()
	project := identity.ProjectOf(ctx).ID
	name := `"recovery_write_fails_` + project + `"`
	for _, statement := range []string{
		`CREATE FUNCTION ` + name + `() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'the write fails'; END $$`,
		`CREATE TRIGGER ` + name + ` BEFORE UPDATE ON recovery_codes
			FOR EACH ROW WHEN (NEW.project_id = '` + project + `') EXECUTE FUNCTION ` + name + `()`,
	} {
		_, err := w.db.Exec(ctx, statement)
		require.NoError(t, err)
	}
	return func() {
		_, err := w.db.Exec(ctx, `DROP TRIGGER `+name+` ON recovery_codes`)
		require.NoError(t, err)
	}
}

func TestAnAuthenticatorCodeServesOnce(t *testing.T) {
	t.Parallel()
	code := func(t *testing.T, step int64) string {
		t.Helper()
		return authenticatorCode(t, authenticatorOfAlice, step)
	}

	t.Run("twice", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		check := w.checking(t, authenticator{w.Service}, w.alice, code(t, authenticatorStep))
		proven, err := check(ctx)
		require.NoError(t, err)
		assert.Equal(t, authenticatorStep, proven.CodeStep)

		require.NoError(t, w.finishing(ctx, t, check, nil))
		assert.Equal(t, authenticatorStep, w.lastStep(ctx, t, w.alice))
		// The code still fits: only spending it finds that it was used.
		authenticatorRefusal(t, w.finishing(ctx, t, check, nil), connect.CodeUnauthenticated, refusal.CodeWrong)
	})
	t.Run("twice at once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		check := w.checking(t, authenticator{w.Service}, w.alice, code(t, authenticatorStep))
		authenticatorRefusal(t, w.inTurn(ctx, t, check, check, nil), connect.CodeUnauthenticated, refusal.CodeWrong)
	})
	t.Run("the one before after the one of now", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		now := w.checking(t, authenticator{w.Service}, w.alice, code(t, authenticatorStep))
		before := w.checking(t, authenticator{w.Service}, w.alice, code(t, authenticatorStep-1))
		authenticatorRefusal(t, w.inTurn(ctx, t, now, before, nil), connect.CodeUnauthenticated, refusal.CodeWrong)
		authenticatorRefusal(t, w.finishing(ctx, t, before, nil), connect.CodeUnauthenticated, refusal.CodeWrong)
		assert.Equal(t, authenticatorStep, w.lastStep(ctx, t, w.alice))
	})
	t.Run("a transaction that is undone leaves it good", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		check := w.checking(t, authenticator{w.Service}, w.alice, code(t, authenticatorStep))
		require.ErrorIs(t, w.finishing(ctx, t, check, errAuthenticatorUndone), errAuthenticatorUndone)
		require.NoError(t, w.inTurn(ctx, t, check, check, errAuthenticatorUndone), "the one that waited has it")
		assert.Equal(t, authenticatorStep, w.lastStep(ctx, t, w.alice))
	})
	t.Run("the next one is taken", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		require.NoError(t, w.finishing(ctx, t, w.checking(t, authenticator{w.Service}, w.alice, code(t, authenticatorStep)), nil))
		require.NoError(t, w.finishing(ctx, t, w.checking(t, authenticator{w.Service}, w.alice, code(t, authenticatorStep+1)), nil))
		assert.Equal(t, authenticatorStep+1, w.lastStep(ctx, t, w.alice))
		assert.Less(t, w.lastStep(ctx, t, w.bob), authenticatorStep, "another account's authenticator is as it was")
	})
}

func TestARecoveryCodeServesOnce(t *testing.T) {
	t.Parallel()

	t.Run("twice", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		check := w.checking(t, recoveryCode{w.Service}, w.alice, "abcde-23456")
		require.NoError(t, w.finishing(ctx, t, check, nil))
		assert.Zero(t, w.codesLeft(ctx, t, w.alice))
		authenticatorRefusal(t, w.finishing(ctx, t, check, nil), connect.CodeUnauthenticated, refusal.CodeWrong)
	})
	t.Run("twice at once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		check := w.checking(t, recoveryCode{w.Service}, w.alice, recoveryOfAlice)
		authenticatorRefusal(t, w.inTurn(ctx, t, check, check, nil), connect.CodeUnauthenticated, refusal.CodeWrong)
	})
	t.Run("a transaction that is undone leaves it good", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		check := w.checking(t, recoveryCode{w.Service}, w.alice, recoveryOfAlice)
		require.ErrorIs(t, w.finishing(ctx, t, check, errAuthenticatorUndone), errAuthenticatorUndone)
		assert.Equal(t, 1, w.codesLeft(ctx, t, w.alice))
		require.NoError(t, w.inTurn(ctx, t, check, check, errAuthenticatorUndone), "the one that waited has it")
		assert.Zero(t, w.codesLeft(ctx, t, w.alice))
	})
	t.Run("the write fails", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		check := w.checking(t, recoveryCode{w.Service}, w.alice, recoveryOfAlice)
		mend := w.breakRecoveryCodes(ctx, t)
		authenticatorFault(t, w.finishing(ctx, t, check, nil))
		assert.Equal(t, 1, w.codesLeft(ctx, t, w.alice))
		mend()
		require.NoError(t, w.finishing(ctx, t, check, nil))
	})
	t.Run("another account's", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		others := w.finishing(ctx, t, w.checking(t, recoveryCode{w.Service}, w.bob, recoveryOfAlice), nil)
		wrong := w.finishing(ctx, t, w.checking(t, recoveryCode{w.Service}, w.alice, "ZZZZZ-77777"), nil)
		assert.Equal(t,
			refusedWith(t, wrong, connect.CodeUnauthenticated, refusal.CodeWrong),
			refusedWith(t, others, connect.CodeUnauthenticated, refusal.CodeWrong))
		assert.Equal(t, 1, w.codesLeft(ctx, t, w.alice))
	})
}

func TestOneCodeOneFinishBelowTheCalls(t *testing.T) {
	t.Parallel()

	t.Run("an authenticator's code", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		check := w.checking(t, authenticator{w.Service}, w.alice, authenticatorCode(t, authenticatorOfAlice, authenticatorStep))
		w.requireOneOf(t, w.atOnce(ctx, check), refusal.CodeWrong)
		assert.Equal(t, authenticatorStep, w.lastStep(ctx, t, w.alice))
	})
	t.Run("a recovery code", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		w.requireOneOf(t, w.atOnce(ctx, w.checking(t, recoveryCode{w.Service}, w.alice, recoveryOfAlice)), refusal.CodeWrong)
		assert.Zero(t, w.codesLeft(ctx, t, w.alice))
	})
	t.Run("a passkey's answer", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		device := newAuthenticatorDevice(t)
		passkeys := store.NewPasskeys(w.db)
		added, err := passkeys.Insert(ctx, store.Passkey{
			ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, CredentialID: device.credentialID(), UserID: w.alice,
			PublicKey: device.publicKey(t), SignCount: 6, CreatedAtMs: authenticatorNow.Add(-time.Hour).UnixMilli(),
		})
		require.NoError(t, err)
		require.True(t, added)

		asked, err := passkey{w.Service}.Ask(ctx, identity.ProofAttempt{ID: "proof-1", Way: identity.WayPasskey}, identity.Start{})
		require.NoError(t, err)
		challenge, err := kept[passkeyChallenge](asked.Attempt)
		require.NoError(t, err)
		answer := identity.Answer{PasskeyJSON: device.answer(t, challenge.Challenge, w.alice, 7)}

		w.requireOneOf(t, w.atOnce(ctx, func(ctx context.Context) (identity.Proven, error) {
			return passkey{w.Service}.Check(ctx, asked.Attempt, answer)
		}), refusal.PasskeyWrong)
		row, err := passkeys.ByCredential(ctx, device.credentialID())
		require.NoError(t, err)
		require.NotNil(t, row)
		assert.Equal(t, int64(7), row.SignCount)
	})
	t.Run("a recovery code that cannot be written down opens no session", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAuthenticatorWorld(t)
		w.breakRecoveryCodes(ctx, t)
		sessions := store.NewSessions(w.db)
		sid := identity.NewID()
		proven, err := w.checking(t, recoveryCode{w.Service}, w.alice, recoveryOfAlice)(ctx)
		require.NoError(t, err)

		authenticatorFault(t, w.db.InTx(ctx, func(ctx context.Context) error {
			row := store.SessionRow{
				ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, SID: sid, UserID: w.alice,
				CreatedAtMs: authenticatorNow.UnixMilli(), SecondFactor: true,
			}
			if err := sessions.Insert(ctx, row); err != nil {
				return err
			}
			return proven.Spend(ctx)
		}))
		opened, err := sessions.Get(ctx, sid)
		require.NoError(t, err)
		assert.Nil(t, opened)
		assert.Equal(t, 1, w.codesLeft(ctx, t, w.alice))
	})
}

// authenticatorDevice is a passkey in software that signs real answers for the relying party of authenticatorParties.
type authenticatorDevice struct {
	key *ecdsa.PrivateKey
	id  []byte
}

func newAuthenticatorDevice(t *testing.T) authenticatorDevice {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	id := make([]byte, 16)
	_, err = rand.Read(id)
	require.NoError(t, err)
	return authenticatorDevice{key: key, id: id}
}

func (d authenticatorDevice) credentialID() string { return base64.RawURLEncoding.EncodeToString(d.id) }

// publicKey is the device's key as a server keeps it: an ES256 key in COSE form.
func (d authenticatorDevice) publicKey(t *testing.T) string {
	t.Helper()
	point, err := d.key.PublicKey.Bytes() // 0x04, then 32 bytes of X and 32 of Y.
	require.NoError(t, err)
	key := append([]byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}, point[1:33]...)
	key = append(key, 0x22, 0x58, 0x20)
	return base64.StdEncoding.EncodeToString(append(key, point[33:]...))
}

// answer signs a challenge as a device that checked who held it.
func (d authenticatorDevice) answer(t *testing.T, challenge, userID string, counter uint32) string {
	t.Helper()
	const presentAndVerified = 0x01 | 0x04
	site := sha256.Sum256([]byte("example.com"))
	data := binary.BigEndian.AppendUint32(append(site[:], presentAndVerified), counter)
	client, err := json.Marshal(map[string]any{
		"type": "webauthn.get", "challenge": challenge, "origin": "https://example.com", "crossOrigin": false,
	})
	require.NoError(t, err)
	clientSum := sha256.Sum256(client)
	digest := sha256.Sum256(append(append([]byte{}, data...), clientSum[:]...))
	signature, err := ecdsa.SignASN1(rand.Reader, d.key, digest[:])
	require.NoError(t, err)

	text := base64.RawURLEncoding.EncodeToString
	answer, err := json.Marshal(map[string]any{
		"id": d.credentialID(), "rawId": d.credentialID(), "type": "public-key",
		"response": map[string]string{
			"authenticatorData": text(data), "clientDataJSON": text(client), "signature": text(signature), "userHandle": text([]byte(userID)),
		},
	})
	require.NoError(t, err)
	return string(answer)
}
