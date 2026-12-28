//go:build e2e

package ways

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/golang-migrate/migrate/v4"
	pgxmigrate "github.com/golang-migrate/migrate/v4/database/pgx/v5"
	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/repo/postgres"
)

// beforePrograms is the newest version of the tables of the release before programs.
const beforePrograms = 100

// moveFromBefore takes the tables of a World back to the release before programs, writes what a server of that release
// had written, moves them as an upgrade does, and starts the service anew.
func moveFromBefore(w *World, wrote func(ctx context.Context, tx pgx.Tx) error) {
	w.T.Helper()
	config, err := pgx.ParseConfig(w.Database.DSN)
	require.NoError(w.T, err)
	conns := stdlib.OpenDB(*config)
	target, err := pgxmigrate.WithInstance(conns, &pgxmigrate.Config{})
	require.NoError(w.T, err)
	source, err := iofs.New(os.DirFS("../../internal/repo/postgres/migrations"), ".")
	require.NoError(w.T, err)
	m, err := migrate.NewWithInstance("module", source, "test", target)
	require.NoError(w.T, err)
	defer func() { _, _ = m.Close() }()
	require.NoError(w.T, m.Migrate(beforePrograms))

	w.Database.connected(func(ctx context.Context, conn *pgx.Conn) error {
		return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SELECT set_config('app.current_project_id', $1, true)`, w.Product.ID); err != nil {
				return err
			}
			return wrote(ctx, tx)
		})
	})

	require.NoError(w.T, postgres.Migrate(w.Database.DSN))
	w.Database.open() // The tables that were made again are read by the tests too.
	w.Restart()
}

// digestOfBefore stands for what the release before kept of a secret. Nothing reads it any more.
func digestOfBefore(secret string) string {
	digest := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(digest[:])
}

// A database as the release before left it is moved. The service asks with the secret it had, what the client held is
// dead, and after one more yes the client goes on as it did.
func TestAClientOfBeforeAsksOnceMore(t *testing.T) {
	t.Parallel()
	const editor, code, refresh = "editor-client", "a code of before", "a refresh token of before"
	s := newProgramStory(t)
	w, product := s.w, s.w.Product
	mail := product.AddApp("Mail", pb.AppKind_APP_KIND_OIDC)
	signsIn := func() *pb.OIDCClient {
		return Do(w, product.signedInOwner().GetProjectOIDCClient, &pb.GetProjectOIDCClientRequest{
			ProjectId: product.ID, ClientId: mail.Client.GetClientId(),
		}).GetClient()
	}
	was := signsIn()
	back := w.programBack()

	moveFromBefore(w, func(ctx context.Context, tx pgx.Tx) error {
		now := w.Clock.Now().UnixMilli()
		client := func(id string, resources []map[string]any) error {
			registration, err := json.Marshal(map[string]any{
				"name": "Editor", "redirect_uris": []string{back}, "resources": resources,
				"grant_types": []string{"authorization_code", "refresh_token"}, "disabled": false,
			})
			if err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `INSERT INTO oauth_clients
				(project_id, id, kind, registration_json, revision, consent_revision, created_at_ms, updated_at_ms)
				VALUES ($1, $2, 'native_public', $3, 1, 1, $4, $4)`, product.ID, id, string(registration), now)
			return err
		}
		if err := client(editor, []map[string]any{
			{"resource": s.messages.Server.URL, "scopes": []string{programAttackReads}},
		}); err != nil {
			return err
		}
		// The other client has no service, and the id of the app that signs people in.
		if err := client(mail.Client.GetClientId(), []map[string]any{}); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO non_human_identity_authorizations
			(project_id, id, client_id, owner_id, code_hash, data_json, revision, expires_at_ms)
			VALUES ($1, 'said-yes', $2, $3, $4, '{}', 1, $5)`,
			product.ID, editor, s.alice.Person.ID, digestOfBefore(code), now+time.Hour.Milliseconds()); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO non_human_identity_delegation_refresh_tokens
			(project_id, token_hash, authorization_id, expires_at_ms) VALUES ($1, $2, 'said-yes', $3)`,
			product.ID, digestOfBefore(refresh), now+time.Hour.Milliseconds())
		return err
	})

	// The release before knew nothing of what a program can do in a service: its owner says it now.
	s.messages.Changed()
	g := &Program{
		w: w, product: product, Name: "Editor", Kind: ByRegistration, ID: editor, Back: back,
		issuer: "https://" + product.Host, near: w.newNetwork(),
	}
	knows, err := g.knowing(t.Context(), s.messages)
	require.NoError(t, err)
	for name, form := range map[string]url.Values{
		"the refresh token": {"grant_type": {"refresh_token"}, "refresh_token": {refresh}},
		"the code": {
			"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {back},
			"code_verifier": {randomHex(32)},
		},
	} {
		form.Set("resource", s.messages.Server.URL)
		_, refused := g.posts(t.Context(), s.alice, knows.Token, form)
		require.NotNil(t, refused, name)
		Equal(t, name+" of before", refused.Word, "invalid_grant")
	}
	assert.Empty(t, programList(s.alice), "what she said before lets nobody in")

	c := g.Asks(s.alice, s.messages, programAttackReads).Yes()
	Equal(t, "what reading answers, the service asking with the secret it had", c.Calls(programAttackReads), http.StatusOK)
	require.Empty(t, c.Renews())
	require.Empty(t, c.Renews())
	assert.Len(t, programList(s.alice), 1)

	other := &Program{
		w: w, product: product, Name: "Editor", Kind: ByRegistration, ID: mail.Client.GetClientId(), Back: back,
		issuer: "https://" + product.Host, near: w.newNetwork(),
	}
	other.AsksAndIsTold(s.alice, s.messages, nil)
	assert.Len(t, programList(s.alice), 1, "the client that had no service acts for nobody")
	now := signsIn()
	assert.True(t, proto.Equal(was, now), "the app that signs people in was %s, and is %s", inWords(was), inWords(now))
}

// callsOfDelegation are the calls that went with delegated access.
var callsOfDelegation = []string{
	"GetNonHumanIdentityAuthorization", "DecideNonHumanIdentityAuthorization", "ListNonHumanIdentityDelegations",
	"RevokeNonHumanIdentityDelegation", "CreateOAuthClient", "GetOAuthClient", "UpdateOAuthClient", "ListOAuthClients",
}

// The calls of delegated access are not there for anybody, the calls about services are answered as before, and a
// token the release before made is worth nothing.
func TestTheCallsOfDelegationAreGone(t *testing.T) {
	t.Parallel()
	t.Run("the calls that went", func(t *testing.T) {
		t.Parallel()
		s := newProgramStory(t)
		acme := raceAcme(s.w)
		s.w.Product.NewProgram("Desk Helper", ByItsAddress).Asks(s.alice, s.messages, programAttackReads).Yes()
		s.w.Staffed()
		staff := s.w.hosting().admin
		callers := map[string]struct {
			device *Device
			token  string
			host   string
		}{
			"a person": {s.alice, s.alice.Access, s.w.Product.Host},
			"an admin": {acme.Admin().Device, acme.Admin().Access, s.w.Product.Host},
			"staff":    {staff, staff.Access, staff.Person.product.Host},
		}
		before := len(programList(s.alice))
		protocols := map[string]connect.ClientOption{"Connect": connect.WithClientOptions(), "gRPC": connect.WithGRPC()}
		for who, caller := range callers {
			for protocol, option := range protocols {
				for _, call := range callsOfDelegation {
					client := connect.NewClient[emptypb.Empty, emptypb.Empty](
						&http.Client{Transport: s.w.transport(caller.device)},
						"https://"+caller.host+"/identity.v1.IdentityService/"+call, option)
					r := connect.NewRequest(&emptypb.Empty{})
					r.Header().Set("Authorization", "Bearer "+caller.token)
					_, err := client.CallUnary(t.Context(), r)
					Equal(t, who+" sends "+call+" over "+protocol, connect.CodeOf(err), connect.CodeUnimplemented)
				}
			}
		}
		assert.Len(t, programList(s.alice), before)
		for _, table := range []string{"oauth_clients", "non_human_identity_authorizations"} {
			assert.Zero(t, s.w.Database.Kept(table, "true"), table)
		}
	})

	t.Run("the calls about services that a project had", func(t *testing.T) {
		t.Parallel()
		s := newProgramStory(t)
		id := s.w.Product.ID
		owner := s.w.Product.signedInOwner
		made := Do(s.w, owner().RegisterProjectResourceServer,
			&pb.RegisterProjectResourceServerRequest{ProjectId: id, Resource: "https://files.example"})
		row := made.GetResourceServer()
		servicesAsBefore(t, s.w, row, made.GetSecret(), "https://files.example")
		assertListed(t, Do(s.w, owner().ListProjectResourceServers,
			&pb.ListProjectResourceServersRequest{ProjectId: id}).GetResourceServers(), row)
		rotated := Do(s.w, owner().RotateProjectResourceServerSecret, &pb.RotateProjectResourceServerSecretRequest{
			ProjectId: id, ResourceServerId: row.GetResourceServerId(),
		})
		servicesAsBefore(t, s.w, rotated.GetResourceServer(), rotated.GetSecret(), "https://files.example")
		assert.NotEqual(t, made.GetSecret(), rotated.GetSecret())
		Do(s.w, owner().DeleteProjectResourceServer, &pb.DeleteProjectResourceServerRequest{
			ProjectId: id, ResourceServerId: row.GetResourceServerId(),
		})
		for _, left := range Do(s.w, owner().ListProjectResourceServers,
			&pb.ListProjectResourceServersRequest{ProjectId: id}).GetResourceServers() {
			assert.NotEqual(t, row.GetResourceServerId(), left.GetResourceServerId())
		}
	})

	t.Run("the calls about services that the staff had", func(t *testing.T) {
		t.Parallel()
		s := newProgramStory(t)
		id := s.w.Product.ID
		staff := s.w.Staffed
		made := Do(s.w, staff().AdminRegisterResourceServer,
			&pb.AdminRegisterResourceServerRequest{ProjectId: id, Resource: "https://files.example"})
		row := made.GetResourceServer()
		servicesAsBefore(t, s.w, row, made.GetSecret(), "https://files.example")
		assertListed(t, Do(s.w, staff().AdminListResourceServers,
			&pb.AdminListResourceServersRequest{ProjectId: id}).GetResourceServers(), row)
		rotated := Do(s.w, staff().AdminRotateResourceServerSecret, &pb.AdminRotateResourceServerSecretRequest{
			ProjectId: id, ResourceServerId: row.GetResourceServerId(),
		})
		servicesAsBefore(t, s.w, rotated.GetResourceServer(), rotated.GetSecret(), "https://files.example")
		assert.NotEqual(t, made.GetSecret(), rotated.GetSecret())
		Do(s.w, staff().AdminDeleteResourceServer, &pb.AdminDeleteResourceServerRequest{
			ProjectId: id, ResourceServerId: row.GetResourceServerId(),
		})
		for _, left := range Do(s.w, staff().AdminListResourceServers,
			&pb.AdminListResourceServersRequest{ProjectId: id}).GetResourceServers() {
			assert.NotEqual(t, row.GetResourceServerId(), left.GetResourceServerId())
		}
	})

	t.Run("a token of the release before", func(t *testing.T) {
		t.Parallel()
		s := newProgramStory(t)
		c := s.w.Product.NewProgram("Desk Helper", ByItsAddress).Asks(s.alice, s.messages, programAttackReads).Yes()
		signs, can := s.w.signer.(interface {
			SignProgramToken(context.Context, map[string]any) (string, error)
		})
		require.True(t, can)
		now := s.w.Clock.Now()
		old, err := signs.SignProgramToken(t.Context(), map[string]any{
			"sub": "a-robot", "kind": "non_human", "act": map[string]string{"sub": s.alice.Person.ID},
			"iss": "https://" + s.w.Product.Host, "project": s.w.Product.ID, "aud": []string{s.messages.Server.URL},
			"client_id": c.Program.id(), "scope": programAttackReads, "grant_id": "a-grant-of-before", "sid": "a-session",
			"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "jti": randomHex(16),
		})
		require.NoError(t, err)
		Equal(t, "what reading answers with a token of today", c.Calls(programAttackReads), http.StatusOK)
		before := c.Copy()
		before.Access = old
		answer, err := before.calls(programAttackReads)
		require.NoError(t, err)
		Equal(t, "with the token of the release before", answer.status, http.StatusUnauthorized)
		assert.Contains(t, answer.header.Get("WWW-Authenticate"), "invalid_token", "the service was told it is not active")
	})
}

// servicesAsBefore checks every field a service had before programs, and those it has beside them.
func servicesAsBefore(t *testing.T, w *World, row *pb.ResourceServer, secret, resource string) {
	t.Helper()
	assert.NotEmpty(t, secret)
	assert.NotEmpty(t, row.GetResourceServerId())
	Equal(t, "the resource", row.GetResource(), resource)
	assert.InDelta(t, w.Clock.Now().UnixMilli(), row.GetCreatedAtMs(), float64(time.Minute.Milliseconds()))
	assert.InDelta(t, w.Clock.Now().UnixMilli(), row.GetSecretSetAtMs(), float64(time.Minute.Milliseconds()))
	assert.Positive(t, row.GetRevision(), "new beside them")
	assert.Empty(t, row.GetSettings().GetScopes(), "a service registered as before takes no program")
}

// assertListed checks that the list has row as it was answered.
func assertListed(t *testing.T, list []*pb.ResourceServer, row *pb.ResourceServer) {
	t.Helper()
	for _, one := range list {
		if one.GetResourceServerId() == row.GetResourceServerId() {
			assert.True(t, proto.Equal(row, one), "listed as %s, and was %s", inWords(one), inWords(row))
			return
		}
	}
	t.Errorf("the service %s is not listed", row.GetResource())
}
