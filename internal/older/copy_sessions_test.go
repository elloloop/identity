package older_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// copyOn is a session of an account.
func copyOn(sid, userID string, atMs int64, more copyRow) copySeed {
	return copyWith(copySeed{"sessions", copyRow{"sid": sid, "user_id": userID, "created_at_ms": atMs}}, more)
}

// copyToken is a refresh token of an account that can still be used. An empty sid is what a server that kept no
// sessions wrote.
func copyToken(id, sid, userID string, atMs int64, more copyRow) copySeed {
	return copyWith(copySeed{"refresh_tokens", copyRow{"id": id, "sid": sid, "user_id": userID, "created_at_ms": atMs}}, more)
}

// copyWith is a row with some more of its columns named.
func copyWith(seed copySeed, more copyRow) copySeed {
	maps.Copy(seed.row, more)
	return seed
}

// copyDigest is what the database keeps of a refresh token.
func copyDigest(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// copyVisitor is whoever holds a session, at the door of their own space, in a project that offers every way.
func copyVisitor(ctx context.Context, t *testing.T, w *copyWorld, sid string) identity.Visitor {
	t.Helper()
	return copyVisitorAt(ctx, t, w, sid, "")
}

// copyVisitorAt is whoever holds a session, at the door of a company. Both ids are as the database has them.
func copyVisitorAt(ctx context.Context, t *testing.T, w *copyWorld, sid, tenantID string) identity.Visitor {
	t.Helper()
	found, err := store.NewVisitors(w.db).At(ctx, sid, tenantID)
	require.NoError(t, err)
	require.NotNil(t, found, sid)
	return copyAtDoor(found.Visitor)
}

// copyAtDoor is a visitor as the database has them, with what whoever asks a door adds.
func copyAtDoor(v identity.Visitor) identity.Visitor {
	v.Kind, v.Project, v.PublicMail, v.NowMs = identity.ClaimPerson, copyEveryWay, map[string]bool{}, identity.NowMs()
	v.Project.OwnAddresses, v.Project.AddressInTokens = "any", true
	v.Project.Times = identity.Times{RecentSeconds: 900, PhoneQuietDays: 90, RecoveryHoldDays: 7}
	return v
}

// TestCopySessions gives every live refresh token a session.
func TestCopySessions(t *testing.T) {
	t.Parallel()
	alice := copyUser("alice", nil)
	t.Run("the rows", func(t *testing.T) {
		t.Parallel()
		copyCases(t, []copyCase{
			{
				"a server that kept sessions",
				[]copySeed{alice, copyOn("laptop", "alice", 5, nil), copyToken("first", "laptop", "alice", 7, copyRow{"session_started_at_ms": 5})},
				[]string{"session laptop of alice since 5", "token first of laptop"},
			},
			{
				"one that did not, and wrote down when it began",
				[]copySeed{alice, copyToken("first", "", "alice", 7, copyRow{"session_started_at_ms": 5})},
				[]string{"session first of alice since 5", "token first of first"},
			},
			{
				"one that did not, and wrote nothing down",
				[]copySeed{alice, copyToken("first", "", "alice", 7, nil)},
				[]string{"session first of alice since 7", "token first of first"},
			},
			{
				"a token that names a session nobody wrote",
				[]copySeed{alice, copyToken("first", "laptop", "alice", 7, nil)},
				[]string{"session laptop of alice since 7", "token first of laptop"},
			},
			{
				"two tokens of such a session, and the older one says when it began",
				[]copySeed{alice, copyToken("second", "laptop", "alice", 9, nil), copyToken("first", "laptop", "alice", 7, nil)},
				[]string{"session laptop of alice since 7", "token first of laptop", "token second of laptop"},
			},
			{
				"two devices of one account",
				[]copySeed{alice, copyToken("laptop", "", "alice", 7, nil), copyToken("phone", "", "alice", 9, nil)},
				[]string{"session laptop of alice since 7", "session phone of alice since 9", "token laptop of laptop", "token phone of phone"},
			},
			{
				"two accounts",
				[]copySeed{
					alice, copyUser("bob", nil), copyToken("first", "", "alice", 7, nil), copyOn("tablet", "bob", 8, nil), copyToken("second", "tablet", "bob", 9, nil),
				},
				[]string{"session first of alice since 7", "session tablet of bob since 8", "token first of first", "token second of tablet"},
			},
			{
				"a token that was exchanged, and the one it was exchanged for",
				[]copySeed{
					alice, copyToken("used", "", "alice", 5, copyRow{"consumed_at_ms": 7, "session_started_at_ms": 5}),
					copyToken("live", "", "alice", 7, copyRow{"session_started_at_ms": 5}),
				},
				[]string{"session live of alice since 5", "token used of none", "token live of live"},
			},
			{
				"an ended session with a token that would still do",
				[]copySeed{alice, copyOn("laptop", "alice", 5, copyRow{"revoked_at_ms": 8}), copyToken("first", "laptop", "alice", 7, nil)},
				[]string{"session laptop of alice since 5 ended", "token first of laptop"},
			},
			{"only a used token", []copySeed{alice, copyToken("used", "", "alice", 5, copyRow{"consumed_at_ms": 7})}, []string{"token used of none"}},
			{
				"a used token of a session nobody wrote",
				[]copySeed{alice, copyToken("used", "laptop", "alice", 5, copyRow{"consumed_at_ms": 7})},
				[]string{"token used of laptop"},
			},
			{"a token that is over", []copySeed{alice, copyToken("over", "", "alice", 5, copyRow{"expires_at_ms": 9})}, []string{"token over of none"}},
			{"a session with no token left", []copySeed{alice, copyOn("laptop", "alice", 5, nil)}, []string{"session laptop of alice since 5"}},
			{"nobody signed in", []copySeed{alice}, nil},
		}, func(ctx context.Context, t *testing.T, w *copyWorld) []string {
			t.Helper()
			assert.Zero(t, w.count(ctx, t, `SELECT count(*) FROM sessions WHERE project_id = $1 AND (id !~ '^[0-9a-f]{32}$' OR second_factor OR ended_why <> '')`))
			return w.lines(ctx, t, `
				SELECT 'session ' || sid || ' of ' || user_id || ' since ' || created_at_ms || CASE WHEN revoked_at_ms > 0 THEN ' ended' ELSE '' END
				FROM sessions WHERE project_id = $1
				UNION ALL
				SELECT 'token ' || id || ' of ' || CASE WHEN sid = '' THEN 'none' ELSE sid END FROM refresh_tokens WHERE project_id = $1`)
		})
	})
}

// TestCopyEarlierProofs gives every live session the one proof it is worth.
func TestCopyEarlierProofs(t *testing.T) {
	t.Parallel()
	alice, back := copyUser("alice", nil), copyRecovers("first", "alice", "alice@example.com", 5)
	t.Run("the rows", func(t *testing.T) {
		t.Parallel()
		by := copyRow{"recovery_email_id": "first"}
		copyCases(t, []copyCase{
			{"one session", []copySeed{alice, copyOn("laptop", "alice", 5, nil)}, []string{"laptop earlier at 5"}},
			{"one that two steps opened", []copySeed{alice, copyOn("laptop", "alice", 5, copyRow{"second_factor": true})}, []string{"laptop earlier at 5"}},
			{"one that was ended", []copySeed{alice, copyOn("laptop", "alice", 5, copyRow{"revoked_at_ms": 8})}, nil},
			{"two of one account", []copySeed{alice, copyOn("laptop", "alice", 5, nil), copyOn("phone", "alice", 6, nil)}, []string{"laptop earlier at 5", "phone earlier at 6"}},
			{"one the copy made of a token", []copySeed{alice, copyToken("first", "", "alice", 7, nil)}, []string{"first earlier at 7"}},
			{
				"one that a recovery address opened",
				[]copySeed{alice, back, copyOn("laptop", "alice", 5, nil), copyToken("t", "laptop", "alice", 7, by)},
				[]string{"laptop earlier at 5 with first"},
			},
			{
				"one of those that the copy made",
				[]copySeed{alice, back, copyToken("t", "", "alice", 7, by)},
				[]string{"t earlier at 7 with first"},
			},
			{
				"one where only the used token names the address",
				[]copySeed{
					alice, back, copyOn("laptop", "alice", 5, nil), copyToken("used", "laptop", "alice", 7, copyRow{"recovery_email_id": "first", "consumed_at_ms": 8}),
					copyToken("live", "laptop", "alice", 8, nil),
				},
				[]string{"laptop earlier at 5 with first"},
			},
			{
				"one whose recovery address is gone",
				[]copySeed{alice, copyOn("laptop", "alice", 5, nil), copyToken("t", "laptop", "alice", 7, by)},
				[]string{"laptop earlier at 5"},
			},
			{
				"another session of that account",
				[]copySeed{alice, back, copyOn("laptop", "alice", 5, nil), copyToken("t", "laptop", "alice", 7, by), copyOn("phone", "alice", 6, nil)},
				[]string{"laptop earlier at 5 with first", "phone earlier at 6"},
			},
		}, func(ctx context.Context, t *testing.T, w *copyWorld) []string {
			t.Helper()
			assert.Zero(t, w.count(ctx, t, `
				SELECT count(*) FROM session_proofs
				WHERE project_id = $1 AND NOT (way = 'earlier' AND attempt_id = sid AND source = '' AND credential_id = '' AND NOT two_steps)`))
			return w.lines(ctx, t, `
				SELECT sid || ' earlier at ' || proved_at_ms || CASE WHEN identifier_id = '' THEN '' ELSE ' with ' || identifier_id END
				FROM session_proofs WHERE project_id = $1`)
		})
	})

	t.Run("what it opens", func(t *testing.T) {
		t.Parallel()
		w, now := newCopyWorld(t), identity.NowMs()
		two := copyRow{"second_factor": true}
		seeds := slices.Concat(
			copyCompany("acme", "acme.example"),
			[]copySeed{
				copyHolds("alice", "alice@example.com", 5), copyOn("alices", "alice", now, two),
				copyHolds("bob", "bob@acme.example", 60), copyOn("bobs", "bob", now, two),
				copyHolds("carol", "carol@acme.example", 5), copyOn("carols", "carol", now, two),
				copyMember("acme", "alice", nil), copyMember("acme", "bob", nil), copyMember("acme", "carol", nil),
				{"tenants", copyRow{"id": "any"}},
				copyMember("any", "alice", nil), copyPolicy("any", nil),
				{"tenants", copyRow{"id": "two"}},
				copyMember("two", "alice", nil), copyPolicy("two", copyRow{"require_2fa": true}),
				{"tenants", copyRow{"id": "listed"}},
				copyMember("listed", "alice", nil), copyPolicy("listed", copyRow{"allowed_methods": "password"}),
			},
		)
		ctx := w.project(t, "shop", seeds...)
		w.newest(t)
		for _, c := range []struct {
			name, sid, tenant string
			opens             bool
		}{
			{"the own space, where no company controls an address", "alices", "", true},
			{"the own space, where one does", "bobs", "", false},
			{"a company with no rule", "alices", "acme", true},
			{"a company whose rule names no ways", "alices", "any", true},
			{"one that asks for two steps, as it is one at most", "alices", "two", false},
			{"one that names the ways it takes, as nobody knows which it was", "alices", "listed", false},
			{"a company by its own address, proved since it has the domain", "bobs", "acme", true},
			{"one proved before that, which is asked for once more", "carols", "acme", false},
		} {
			tenantID, at := "", door.New().OwnSpace
			if c.tenant != "" {
				tenantID, at = "shop-"+c.tenant, door.New().Company
			}
			missing := at(copyVisitorAt(ctx, t, w, "shop-"+c.sid, tenantID))
			assert.Equal(t, c.opens, len(missing) == 0, "%s: %+v", c.name, missing)
		}
		assert.NotEmpty(t, door.New().OwnStrong(copyVisitor(ctx, t, w, "shop-alices")), "a session from before changes no way in, however new it is")
	})

	t.Run("it goes with the recovery address that opened it", func(t *testing.T) {
		t.Parallel()
		w := newCopyWorld(t)
		ctx := w.project(t, "shop", alice, back, copyOn("laptop", "alice", 5, nil), copyOn("phone", "alice", 5, nil),
			copyToken("t", "laptop", "alice", 7, copyRow{"recovery_email_id": "first"}))
		w.copies(t)
		var ended []store.ProofSession
		require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) (err error) {
			ended, err = store.NewSessionProofs(w.db).DropMadeWith(ctx, []string{"shop-first"})
			return err
		}))
		assert.Equal(t, []store.ProofSession{{SID: "shop-laptop", UserID: "shop-alice", Left: false}}, ended, "nothing is left of it, so it ends")
	})
}
