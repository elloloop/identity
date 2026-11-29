package postgres

import (
	"context"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

// revokedTeammateClaims are the claims of repo's project recorded as revoked
// before they had a key, in order.
func revokedTeammateClaims(ctx context.Context, t *testing.T, repo *pgRepository) []string {
	t.Helper()
	rows, err := repo.pool.Query(ctx, `SELECT claim_id FROM revoked_teammate_claims WHERE project_id=$1 ORDER BY claim_id`, repo.projectID)
	require.NoError(t, err)
	defer rows.Close()
	var claims []string
	for rows.Next() {
		var claim string
		require.NoError(t, rows.Scan(&claim))
		claims = append(claims, claim)
	}
	require.NoError(t, rows.Err())
	return claims
}

// Migration 0077 binds each working key to the teammate's owner and to the
// credential that registered it where the data says who they were, revokes
// the key where it does not, and leaves a key already revoked as it was.
func TestTeammateKeyBindingMigration(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	scratch := createScratchDatabase(ctx, t, dsn)
	migrateToVersion(t, scratch, 76)
	raw, err := pgx.Connect(ctx, scratch)
	require.NoError(t, err)
	defer func() { _ = raw.Close(ctx) }()
	exec := func(sql string, args ...any) {
		t.Helper()
		_, err := raw.Exec(ctx, sql, args...)
		require.NoError(t, err, sql)
	}
	inProject := func(project string) {
		t.Helper()
		exec(`SELECT set_config('app.current_project_id',$1,false)`, project)
	}
	farAhead := time.Now().Add(24 * time.Hour).UnixMilli()

	exec(`INSERT INTO projects (id, storage_scope_id, created_at_ms, updated_at_ms) VALUES ('one','scope-one',0,0),('two','scope-two',0,0)`)
	exec(`INSERT INTO project_credentials (id, project_id, kind, public_id, created_at_ms) VALUES
		('cred-one','one','teammate_key_manager','tk_one',0),
		('cred-one-directory','one','directory_reader','dk_one',0),
		('cred-two-old','two','teammate_key_manager','tk_two_old',0),
		('cred-two-new','two','teammate_key_manager','tk_two_new',0)`)
	exec(`UPDATE project_credentials SET status='revoked', revoked_at_ms=1 WHERE id='cred-two-old'`)

	inProject("one")
	exec(`INSERT INTO users (id, project_id, email, created_at_ms, updated_at_ms) VALUES ('lead','one','lead@example.com',1,1),('admin','one','admin@example.com',1,1)`)
	exec(`INSERT INTO users (id, project_id, email, kind, owner_user_id, created_at_ms, updated_at_ms) VALUES ('mine','one','','agent','lead',1,1)`)
	const insertKey = `INSERT INTO teammate_keys(project_id,id,claim_id,teammate_id,company_id,workstation_id,public_key,algorithm,grant_id,owner_user_id,created_at_ms,revoked_at_ms,revocation_reason) VALUES($1,$2,$2,$3,'co','w',$4,'ecdsa_p256',$5,$6,1000,$7,$8)`
	exec(insertKey, "one", "k-owner", "mine", []byte{0x30, 1}, "g-owner", "lead", 0, "")
	exec(insertKey, "one", "k-admin", "mine", []byte{0x30, 2}, "g-admin", "admin", 0, "")
	exec(insertKey, "one", "k-gone", "deleted-agent", []byte{0x30, 3}, "g-gone", "lead", 0, "")
	exec(insertKey, "one", "k-old", "mine", []byte{0x30, 4}, "g-old", "lead", 5, "released")
	exec(insertKey, "one", "k-drain", "mine", []byte{0x30, 5}, "g-drain", "admin", farAhead, "released")
	exec(insertKey, "one", "k-ungranted", "mine", []byte{0x30, 6}, "", "", 7, "removed")
	exec(`INSERT INTO hire_grants(project_id,id,owner_user_id,teammate_id,placement_id,company_id,created_at_ms,expires_at_ms) VALUES('one','g-pending','lead','mine','pl','co',1000,$1)`, farAhead)
	inProject("two")
	exec(`INSERT INTO users (id, project_id, email, created_at_ms, updated_at_ms) VALUES ('boss','two','boss@example.com',1,1)`)
	exec(`INSERT INTO users (id, project_id, email, kind, owner_user_id, created_at_ms, updated_at_ms) VALUES ('theirs','two','','agent','boss',1,1)`)
	exec(insertKey, "two", "k-two", "theirs", []byte{0x30, 1}, "g-two", "boss", 0, "")

	for _, version := range []uint{77, 76, 77} {
		migrateToVersion(t, scratch, version)
		var columns int
		require.NoError(t, raw.QueryRow(ctx, `SELECT count(*) FROM information_schema.columns WHERE (table_name='teammate_keys' AND column_name IN ('teammate_owner_id','registrar_credential_id')) OR (table_name='hire_grants' AND column_name='teammate_owner_id')`).Scan(&columns))
		require.Equal(t, map[bool]int{true: 3, false: 0}[version == 77], columns)
		var claims, index bool
		require.NoError(t, raw.QueryRow(ctx, `SELECT to_regclass('revoked_teammate_claims') IS NOT NULL, to_regclass('teammate_keys_teammate_idx') IS NOT NULL`).Scan(&claims, &index))
		require.Equal(t, version == 77, claims)
		require.Equal(t, version == 77, index)
	}

	type binding struct {
		owner, registrar, reason string
		working                  bool
	}
	read := func(project, id string) (binding, int64) {
		t.Helper()
		inProject(project)
		var b binding
		var revokedAt int64
		require.NoError(t, raw.QueryRow(ctx, `SELECT teammate_owner_id,registrar_credential_id,revocation_reason,revoked_at_ms FROM teammate_keys WHERE id=$1`, id).Scan(&b.owner, &b.registrar, &b.reason, &revokedAt))
		b.working = revokedAt == 0
		return b, revokedAt
	}
	for id, want := range map[string]binding{
		"k-owner":     {owner: "lead", registrar: "cred-one", working: true},
		"k-admin":     {registrar: "cred-one", reason: service.TeammateKeyRemoved},
		"k-gone":      {registrar: "cred-one", reason: service.TeammateKeyRemoved},
		"k-old":       {owner: "lead", registrar: "cred-one", reason: service.TeammateKeyReleased},
		"k-drain":     {registrar: "cred-one", reason: service.TeammateKeyRemoved},
		"k-ungranted": {owner: "", registrar: "", reason: service.TeammateKeyRemoved},
	} {
		got, _ := read("one", id)
		require.Equal(t, want, got, id)
	}
	two, _ := read("two", "k-two")
	require.Equal(t, binding{owner: "boss", reason: service.TeammateKeyRemoved}, two, "a project with two manager credentials cannot say which registered the key")
	_, oldAt := read("one", "k-old")
	require.Equal(t, int64(5), oldAt, "a key already revoked keeps its time")
	_, drainAt := read("one", "k-drain")
	require.LessOrEqual(t, drainAt, time.Now().UnixMilli(), "a key that was draining stops now")
	var grantOwner string
	require.NoError(t, raw.QueryRow(ctx, `SELECT teammate_owner_id FROM hire_grants WHERE id='g-pending'`).Scan(&grantOwner))
	require.Empty(t, grantOwner, "a grant made before owners were recorded names none")

	_, err = raw.Exec(ctx, insertKey, "one", "k-unbound", "mine", []byte{0x30, 9}, "g-unbound", "lead", 0, "")
	require.ErrorContains(t, err, "teammate_keys_bound", "no working key without its owner and registrar")
}

// A key works only while the credential that registered it is active:
// revoking the credential stops its keys at their next challenge or
// exchange, and no other credential's.
func TestTeammateKeyStopsWithItsRegistrar(t *testing.T) {
	repo, _ := teammateKeyRepo(t)
	ctx := context.Background()
	second := "second-" + teammateRegistrar(repo)
	seedTeammateRegistrar(ctx, t, repo, second)
	_, err := registerGranted(ctx, t, repo, teammateKey(repo, "claim-a", 1))
	require.NoError(t, err)
	bySecond := teammateKey(repo, "claim-b", 2)
	bySecond.RegistrarCredentialID = second
	_, err = registerGranted(ctx, t, repo, bySecond)
	require.NoError(t, err)
	byNobody := teammateKey(repo, "claim-c", 3)
	byNobody.RegistrarCredentialID = "no-such-credential"
	_, err = registerGranted(ctx, t, repo, byNobody)
	require.NoError(t, err)
	challenge := func(id, keyID string) *service.TeammateKeyChallenge {
		return &service.TeammateKeyChallenge{ID: id, KeyID: keyID, Message: "m", CreatedAtMs: 2000, ExpiresAtMs: 62000}
	}
	require.NoError(t, repo.CreateTeammateKeyChallenge(ctx, challenge("pending-a", "key-claim-a")))
	require.NoError(t, repo.CreateTeammateKeyChallenge(ctx, challenge("pending-b", "key-claim-b")))
	require.ErrorIs(t, repo.CreateTeammateKeyChallenge(ctx, challenge("pending-c", "key-claim-c")), service.ErrUnauthenticated, "a key no credential of the project registered")

	require.NoError(t, NewProjectStore(repo, true, nil).RevokeProjectCredential(ctx, repo.projectID, teammateRegistrar(repo), 2500))

	consumed, _, err := repo.ConsumeTeammateKeyChallenge(ctx, "pending-a", "key-claim-a", 3000)
	require.NoError(t, err)
	require.False(t, consumed, "a challenge made before the credential was revoked")
	require.ErrorIs(t, repo.CreateTeammateKeyChallenge(ctx, challenge("late-a", "key-claim-a")), service.ErrUnauthenticated)
	key, err := repo.GetTeammateKey(ctx, "key-claim-a")
	require.NoError(t, err)
	require.Zero(t, key.RevokedAtMs, "the key is not rewritten: its registrar decides")

	consumed, _, err = repo.ConsumeTeammateKeyChallenge(ctx, "pending-b", "key-claim-b", 3000)
	require.NoError(t, err)
	require.True(t, consumed, "another credential's key keeps working")
	require.NoError(t, repo.CreateTeammateKeyChallenge(ctx, challenge("late-b", "key-claim-b")))
}

// A grant registers a key only for the teammate's owner it was made under.
func TestTeammateKeyGrantIsForTheOwnerItWasMadeUnder(t *testing.T) {
	repo, _ := teammateKeyRepo(t)
	ctx := context.Background()
	require.NoError(t, repo.CreateHireGrant(ctx, hireGrant("grant-claim-a")))
	transferred := teammateKey(repo, "claim-a", 1)
	transferred.TeammateOwnerID = "lead-2"
	_, err := repo.RegisterTeammateKey(ctx, transferred, teammatePlacement)
	require.ErrorIs(t, err, service.ErrHireGrantRefused, "the teammate has another owner now")
	stored, err := repo.RegisterTeammateKey(ctx, teammateKey(repo, "claim-a", 1), teammatePlacement)
	require.NoError(t, err, "the refusal left the grant unused")
	require.Equal(t, storedTeammateKey(repo, "claim-a", 1), stored)

	unrecorded := hireGrant("grant-claim-b")
	unrecorded.TeammateOwnerID = ""
	require.NoError(t, repo.CreateHireGrant(ctx, unrecorded))
	ownerless := teammateKey(repo, "claim-b", 2)
	ownerless.TeammateOwnerID = ""
	_, err = repo.RegisterTeammateKey(ctx, ownerless, teammatePlacement)
	require.ErrorIs(t, err, service.ErrHireGrantRefused, "a grant that names no owner registers nothing")
}

// Revoking a claim that has no key ends the claim: a registration that
// arrives afterwards is refused, and leaves its grant unused.
func TestTeammateClaimRevokedBeforeItsKeyNeverGetsOne(t *testing.T) {
	repo, _ := teammateKeyRepo(t)
	ctx := context.Background()
	revocation, err := repo.RevokeTeammateKey(ctx, "claim-early", service.TeammateKeyReclaimed, 9000, 3000)
	require.NoError(t, err)
	require.Equal(t, service.TeammateKeyRevocation{Changed: true}, revocation, "no key stops, and the claim is recorded")
	revocation, err = repo.RevokeTeammateKey(ctx, "claim-early", service.TeammateKeyDrifted, 4000, 4000)
	require.NoError(t, err)
	require.Equal(t, service.TeammateKeyRevocation{}, revocation, "a repeat records nothing")
	var revokedAt int64
	var reason string
	require.NoError(t, repo.pool.QueryRow(ctx, `SELECT revoked_at_ms,revocation_reason FROM revoked_teammate_claims WHERE project_id=$1 AND claim_id='claim-early'`, repo.projectID).Scan(&revokedAt, &reason))
	require.Equal(t, int64(3000), revokedAt, "it ended when it was revoked, whatever the deadline")
	require.Equal(t, service.TeammateKeyReclaimed, reason)

	_, err = registerGranted(ctx, t, repo, teammateKey(repo, "claim-early", 1))
	require.ErrorIs(t, err, service.ErrTeammateClaimRevoked)
	missing, err := repo.GetTeammateKey(ctx, "key-claim-early")
	require.NoError(t, err)
	require.Nil(t, missing)
	next := teammateKey(repo, "claim-next", 1)
	next.GrantID = "grant-claim-early"
	_, err = repo.RegisterTeammateKey(ctx, next, teammatePlacement)
	require.NoError(t, err, "the refused registration left its grant and its key unused")

	other, ok := repo.WithProject("another-project").(*pgRepository)
	require.True(t, ok)
	require.Empty(t, revokedTeammateClaims(ctx, t, other), "another project sees none of it")
}

// Registering and revoking one claim at the same moment end one of two
// ways: the key is stored and revoked, or the claim is recorded as revoked
// and has no key. A working key for a revoked claim never results.
func TestTeammateClaimRegistrationAndRevocationNeverInterleave(t *testing.T) {
	repo, _ := teammateKeyRepo(t)
	ctx := context.Background()
	const rounds = 24
	for i := range rounds {
		claim := fmt.Sprintf("claim-race-%d", i)
		key := teammateKey(repo, claim, byte(i))
		require.NoError(t, repo.CreateHireGrant(ctx, hireGrant(key.GrantID)))
		var wg sync.WaitGroup
		var registerErr, revokeErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, registerErr = repo.RegisterTeammateKey(ctx, key, teammatePlacement)
		}()
		go func() {
			defer wg.Done()
			_, revokeErr = repo.RevokeTeammateKey(ctx, claim, service.TeammateKeyReleased, 2000, 2000)
		}()
		wg.Wait()
		require.NoError(t, revokeErr)
		stored, err := repo.GetTeammateKey(ctx, key.ID)
		require.NoError(t, err)
		if stored == nil {
			require.ErrorIs(t, registerErr, service.ErrTeammateClaimRevoked, claim)
			continue
		}
		require.NoError(t, registerErr)
		require.Equal(t, int64(2000), stored.RevokedAtMs, "%s has a key the revocation missed", claim)
	}
	recorded := revokedTeammateClaims(ctx, t, repo)
	for _, claim := range recorded {
		var keys int
		require.NoError(t, repo.pool.QueryRow(ctx, `SELECT count(*) FROM teammate_keys WHERE project_id=$1 AND claim_id=$2`, repo.projectID, claim).Scan(&keys))
		require.Zero(t, keys, "%s is recorded as revoked without a key, and has one", claim)
	}
}

func TestTeammateKeysListByTeammate(t *testing.T) {
	repo, _ := teammateKeyRepo(t)
	ctx := context.Background()
	for i, claim := range []string{"claim-a", "claim-b", "claim-c"} {
		_, err := registerGranted(ctx, t, repo, teammateKey(repo, claim, byte(i)))
		require.NoError(t, err)
	}
	elsewhere := hireGrant("grant-claim-d")
	elsewhere.TeammateID = "agent-2"
	require.NoError(t, repo.CreateHireGrant(ctx, elsewhere))
	others := teammateKey(repo, "claim-d", 9)
	others.TeammateID = "agent-2"
	_, err := repo.RegisterTeammateKey(ctx, others, teammatePlacement)
	require.NoError(t, err)
	_, err = repo.RevokeTeammateKey(ctx, "claim-b", service.TeammateKeyReleased, 3000, 3000)
	require.NoError(t, err)

	ids := func(keys []*service.TeammateKey) []string {
		out := make([]string, 0, len(keys))
		for _, key := range keys {
			out = append(out, key.ID)
		}
		return out
	}
	page, err := repo.ListTeammateKeys(ctx, "agent-1", "", 2)
	require.NoError(t, err)
	require.Equal(t, []string{"key-claim-a", "key-claim-b"}, ids(page))
	revoked := storedTeammateKey(repo, "claim-b", 1)
	revoked.RevokedAtMs, revoked.RevocationReason = 3000, service.TeammateKeyReleased
	require.Equal(t, revoked, page[1], "a revoked key is listed, with when and why")
	page, err = repo.ListTeammateKeys(ctx, "agent-1", "key-claim-b", 2)
	require.NoError(t, err)
	require.Equal(t, []string{"key-claim-c"}, ids(page))
	page, err = repo.ListTeammateKeys(ctx, "agent-1", "key-claim-c", 2)
	require.NoError(t, err)
	require.Empty(t, page)
	page, err = repo.ListTeammateKeys(ctx, "agent-2", "", service.MaxTeammateKeyListLimit)
	require.NoError(t, err)
	require.Equal(t, []string{"key-claim-d"}, ids(page))

	for name, list := range map[string]func() ([]*service.TeammateKey, error){
		"no teammate": func() ([]*service.TeammateKey, error) { return repo.ListTeammateKeys(ctx, "", "", 10) },
		"no limit":    func() ([]*service.TeammateKey, error) { return repo.ListTeammateKeys(ctx, "agent-1", "", 0) },
		"over the cap": func() ([]*service.TeammateKey, error) {
			return repo.ListTeammateKeys(ctx, "agent-1", "", service.MaxTeammateKeyListLimit+1)
		},
	} {
		_, err := list()
		require.ErrorIs(t, err, service.ErrInvalidArgument, name)
	}
	other, ok := repo.WithProject("another-project").(*pgRepository)
	require.True(t, ok)
	hidden, err := other.ListTeammateKeys(ctx, "agent-1", "", 10)
	require.NoError(t, err)
	require.Empty(t, hidden)
}
