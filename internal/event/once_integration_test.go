package event

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

func TestACallSentAgainRunsOnce(t *testing.T) {
	t.Parallel()
	here, project := storetest.New(t)
	cut := &storetest.Cut{}
	there, _ := storetest.New(t, cut.Into)
	// Two servers, each with a pool of its own.
	servers := []*onceMaker{newOnceMaker(here), newOnceMaker(there)}

	t.Run("thirty at once", func(t *testing.T) {
		const tries = 30
		ctx := onceBy(project, "alice", "CreateTenant")
		var made [tries]string
		var errs [tries]error
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range tries {
			wg.Go(func() {
				<-start
				made[i], errs[i] = servers[i%len(servers)].call(ctx, "one", onceChild())
			})
		}
		close(start)
		wg.Wait()
		require.NoError(t, errors.Join(errs[:]...))
		rows := onceMade(ctx, t, here)
		require.Len(t, rows, 1)
		for _, answer := range made {
			assert.Equal(t, rows[0], answer)
		}
		assert.EqualValues(t, 1, servers[0].runs.Load()+servers[1].runs.Load())
	})

	for name, test := range map[string]struct {
		fate storetest.Fate
		made int // what the first try left behind
	}{
		"the connection breaks after the commit, before its answer": {storetest.Unanswered, 1},
		"the connection breaks before the commit":                   {storetest.Lost, 0},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := onceBy(storetest.Project(t, here), "alice", "CreateTenant")
			broken := false
			cut.When(func(sql string) storetest.Fate {
				if sql != "commit" || broken {
					return storetest.Answered
				}
				broken = true
				return test.fate
			})
			_, err := servers[1].call(ctx, "one", onceChild())
			cut.When(nil)
			require.Error(t, err, "whoever called does not know what became of it")
			assert.True(t, broken)
			before := onceMade(ctx, t, here)
			require.Len(t, before, test.made)

			answer, err := servers[1].call(ctx, "one", onceChild())
			require.NoError(t, err)
			after := onceMade(ctx, t, here)
			assert.Equal(t, []string{answer}, after)
			if test.made == 1 {
				assert.Equal(t, before, after)
			}
			again, err := servers[0].call(ctx, "one", onceChild())
			require.NoError(t, err)
			assert.Equal(t, answer, again)
		})
	}

	t.Run("the id is new once the project keeps it no longer", func(t *testing.T) {
		kept := storetest.Project(t, here)
		ctx := onceBy(identity.WithProject(kept, identity.Project{
			ID: identity.ProjectOf(kept).ID, Ways: identity.ProjectWays{Times: identity.Times{RequestKeptSeconds: 3600}},
		}), "alice", "CreateTenant")
		now := int64(1_800_000_000_000)
		server := newOnceMaker(here)
		server.s.now = func() int64 { return now }
		first, err := server.call(ctx, "one", onceChild())
		require.NoError(t, err)

		now += 3600 * 1000
		swept, err := server.s.SweepRequests(ctx)
		require.NoError(t, err)
		assert.Zero(t, swept)
		again, err := server.call(ctx, "one", onceChild())
		require.NoError(t, err)
		assert.Equal(t, first, again)

		now++
		swept, err = server.s.SweepRequests(ctx)
		require.NoError(t, err)
		assert.Equal(t, 1, swept)
		second, err := server.call(ctx, "one", onceChild())
		require.NoError(t, err)
		assert.NotEqual(t, first, second)
		assert.ElementsMatch(t, []string{first, second}, onceMade(ctx, t, here))
	})
}

// onceColumns returns the columns of the database that hold any of some texts, as "table.column". It asks every table
// there is, so one that comes later is asked too.
func onceColumns(ctx context.Context, t *testing.T, db *store.DB, texts ...string) []string {
	t.Helper()
	rows, err := db.Query(ctx, `
		SELECT c.table_name, c.column_name FROM information_schema.columns c
		JOIN information_schema.tables t USING (table_schema, table_name)
		WHERE c.table_schema = current_schema() AND t.table_type = 'BASE TABLE'
			AND c.data_type IN ('text', 'character varying', 'json', 'jsonb', 'bytea', 'ARRAY')
		ORDER BY 1, 2`)
	require.NoError(t, err)
	type column struct{ Table, Name string }
	columns, err := pgx.CollectRows(rows, pgx.RowToStructByPos[column])
	require.NoError(t, err)
	require.NotEmpty(t, columns)

	var hold []string
	for _, c := range columns {
		table, name := pgx.Identifier{c.Table}.Sanitize(), pgx.Identifier{c.Name}.Sanitize()
		var holds bool
		// A column of bytes is written as hexadecimal, so what is looked for is written so too.
		require.NoError(t, db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM `+table+` CROSS JOIN unnest($1::text[]) AS a (text)
			WHERE position(a.text IN `+name+`::text) > 0 OR position(encode(convert_to(a.text, 'UTF8'), 'hex') IN `+name+`::text) > 0)`,
			texts).Scan(&holds))
		if holds {
			hold = append(hold, c.Table+"."+c.Name)
		}
	}
	return hold
}

func TestAPasswordIsInNoKeptRequest(t *testing.T) {
	t.Parallel()
	db, project := storetest.New(t)
	maker := newOnceMaker(db)
	ctx := onceBy(project, "alice", "CreateManagedChildAccount")

	request := onceChild()
	first, err := maker.call(ctx, "one", request)
	require.NoError(t, err)
	repeat := onceChild()
	repeat.StepUpPassword = "purple stapler"
	again, err := maker.call(ctx, "one", repeat)
	require.NoError(t, err)
	assert.Equal(t, first, again)
	require.Equal(t, 1, onceKept(ctx, t, db))

	require.Contains(t, onceColumns(ctx, t, db, "CreateManagedChildAccount"), "client_requests.procedure", "the search finds what is there")

	secrets := []string{request.Password, request.StepUpPassword, repeat.StepUpPassword}
	assert.Empty(t, onceColumns(ctx, t, db, secrets...))

	// What a password could be tried against: its digest, alone or with any part of the request that is not left out.
	written := func(m proto.Message) string {
		raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
		require.NoError(t, err)
		return string(raw)
	}
	onlyID := onceChild()
	onlyID.ClientRequestId = ""
	onlyStepUp := onceChild()
	onlyStepUp.StepUpPassword = ""
	neither := onceChild()
	neither.ClientRequestId, neither.StepUpPassword = "", ""
	tried := append([]string{
		written(request), written(onlyID), written(onlyStepUp), written(neither),
		written(&identitypb.CreateManagedChildAccountRequest{Password: request.Password}),
		request.Username + request.Password, request.Username + ":" + request.Password,
	}, secrets...)
	var digests []string
	for _, text := range tried {
		sum := sha256.Sum256([]byte(text))
		digests = append(digests, hex.EncodeToString(sum[:]), base64.RawStdEncoding.EncodeToString(sum[:]),
			base64.RawURLEncoding.EncodeToString(sum[:]))
	}
	assert.Empty(t, onceColumns(ctx, t, db, digests...))
}

func TestOneIdForAnotherRequest(t *testing.T) {
	t.Parallel()
	db, project := storetest.New(t)
	maker := newOnceMaker(db)
	ctx := onceBy(project, "alice", "CreateTenantInvitation")
	invitation := func() *identitypb.CreateTenantInvitationRequest {
		return &identitypb.CreateTenantInvitationRequest{
			TenantId: "acme", Email: "bob@acme.example", Role: identity.RoleMember, ClientRequestId: "one",
		}
	}
	first, err := maker.call(ctx, "one", invitation())
	require.NoError(t, err)

	for name, change := range map[string]func(*identitypb.CreateTenantInvitationRequest){
		"another address": func(r *identitypb.CreateTenantInvitationRequest) { r.Email = "carol@acme.example" },
		"another role":    func(r *identitypb.CreateTenantInvitationRequest) { r.Role = identity.RoleAdmin },
		"another company": func(r *identitypb.CreateTenantInvitationRequest) { r.TenantId = "beta" },
	} {
		t.Run(name, func(t *testing.T) {
			request := invitation()
			change(request)
			_, err := maker.call(ctx, "one", request)
			onceRefused(t, err, connect.CodeAlreadyExists, refusal.RequestIDReused)
			for _, asked := range []string{"bob", "acme", first} {
				assert.NotContains(t, err.Error(), asked, "it does not tell what the first asked for, nor what it made")
			}
			assert.Equal(t, []string{first}, onceMade(ctx, t, db))
		})
	}

	again, err := maker.call(ctx, "one", invitation())
	require.NoError(t, err)
	assert.Equal(t, first, again)
}
