package app

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/older"
	"github.com/elloloop/identity/internal/repo/postgres"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
	"github.com/elloloop/identity/pkg/passkeys"
	"github.com/elloloop/identity/pkg/passwords"
)

const (
	scimLoginPath  = "/identity.v1.IdentityService/PasswordLogin"
	scimSignupPath = "/identity.v1.IdentityService/PasswordSignup"
)

// newSCIMLoginApp serves the full chain with SCIM provisioning into the
// project sign-in resolves to, and returns the repository bound to it.
func newSCIMLoginApp(t *testing.T) (http.Handler, service.Repository, string) {
	t.Helper()
	return newSCIMLoginAppAt(t, storetest.DSN(t))
}

// newSCIMLoginAppAt does what newSCIMLoginApp does, with the database at dsn.
func newSCIMLoginAppAt(t *testing.T, dsn string) (http.Handler, service.Repository, string) {
	t.Helper()
	cfg := newTestConfig()
	cfg.DefaultProjectID = config.DefaultProjectIDFallback
	cfg.SCIMEnabled = true
	cfg.SCIMBearerToken = strings.Repeat("s", 32)
	cfg.SCIMProjectID = cfg.DefaultProjectID
	pk, err := passkeys.NewWebAuthnService(passkeys.Config{RPID: "localhost", RPName: "Identity Test", Origin: "http://localhost:9002"})
	if err != nil {
		t.Fatalf("NewWebAuthnService: %v", err)
	}
	deps, _ := onDatabaseAt(t, dsn, Deps{
		Config:             cfg,
		Logger:             zap.NewNop(),
		Signer:             jwttest.NewSigner(t, "scim-login"),
		Passkeys:           pk,
		TOTPKey:            []byte("01234567890123456789012345678901"),
		TOTPRecoveryPepper: []byte("test-recovery-pepper!@#$%^&*()_+ABCDEFGH"),
	})
	built, err := New(t.Context(), deps)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	built.Start()
	stops(t, built)
	return built.Handler, deps.Repo.WithProject(cfg.SCIMProjectID), cfg.SCIMBearerToken
}

// scimAddress is the address of the account a directory of the default project knows by id, as the database keeps it.
func scimAddress(t *testing.T, repo service.Repository, id string) string {
	t.Helper()
	var address string
	require.NoError(t, storeOf(repo).QueryRow(keptIn(t, config.DefaultProjectIDFallback), `
		SELECT i.value FROM directory_people d
		JOIN identifiers i ON i.project_id = d.project_id AND i.id = d.identifier_id
		WHERE d.project_id = $1 AND d.id = $2`,
		config.DefaultProjectIDFallback, id).Scan(&address))
	return address
}

// scimHolders are the accounts of the default project that have an address, written exactly so.
func scimHolders(t *testing.T, repo service.Repository, address string) []string {
	t.Helper()
	var holders []string
	require.NoError(t, storeOf(repo).QueryRow(keptIn(t, config.DefaultProjectIDFallback), `
		SELECT COALESCE(array_agg(user_id), '{}') FROM identifiers
		WHERE project_id = $1 AND kind = 'email' AND value = $2 AND state <> 'taken_back'`,
		config.DefaultProjectIDFallback, address).Scan(&holders))
	return holders
}

// An identity provider sends userName as the directory spells it. SCIM stores
// it in the canonical form sign-up stores, so the provisioned account is the
// one sign-in resolves — however the user types the address — and a later
// self-sign-up with the same mailbox is a duplicate rather than a second,
// unprovisioned account outside SCIM deprovisioning.
func TestSCIM_ProvisionedAccountIsTheOneSignInResolves(t *testing.T) {
	h, repo, token := newSCIMLoginApp(t)

	create := scimReq(t, h, http.MethodPost, "/scim/v2/Users", token,
		`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"Élodie.Martin+HR@Example.com","active":true}`)
	if create.Code != http.StatusCreated {
		t.Fatalf("create: status = %d body=%s, want 201", create.Code, create.Body.String())
	}
	const canonical = "élodie.martin@example.com"
	holders := scimHolders(t, repo, canonical)
	require.Len(t, holders, 1, "the provisioned account has the canonical address")
	userID := holders[0]

	// The SCIM filter finds it by the address as the directory spells it.
	list := scimReq(t, h, http.MethodGet,
		`/scim/v2/Users?filter=userName%20eq%20%22%C3%89lodie.Martin%2BHR@Example.com%22`, token, "")
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), `"totalResults":1`) {
		t.Fatalf("filtered list: status = %d body=%s, want one result", list.Code, list.Body.String())
	}

	const password = "correct horse battery staple 42"
	hash, err := passwords.Hash(password)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	_, err = storeOf(repo).Exec(keptIn(t, config.DefaultProjectIDFallback),
		`UPDATE users SET password_hash = $3 WHERE project_id = $1 AND id = $2`, config.DefaultProjectIDFallback, userID, hash)
	require.NoError(t, err)
	for _, typed := range []string{"ÉLODIE.MARTIN@EXAMPLE.COM", "élodie.martin+hr@example.com"} {
		login := postRPC(t, h, scimLoginPath, `{"email":"`+typed+`","password":"`+password+`"}`, nil)
		if login.Code != http.StatusOK {
			t.Fatalf("PasswordLogin(%q): status = %d body=%s, want 200", typed, login.Code, login.Body.String())
		}
		if !strings.Contains(login.Body.String(), userID) {
			t.Fatalf("PasswordLogin(%q) signed in as someone else: %s", typed, login.Body.String())
		}
	}

	dup := postRPC(t, h, scimSignupPath, `{"email":"ÉLODIE.MARTIN+x@example.com","password":"`+password+`"}`, nil)
	if dup.Code == http.StatusOK {
		t.Fatalf("self-sign-up duplicated the provisioned mailbox: %s", dup.Body.String())
	}
	require.Equal(t, []string{userID}, scimHolders(t, repo, canonical), "only the provisioned account has the mailbox")
}

// An account that a directory made before addresses were kept in one spelling has its address as the directory spelled it.
// The move to this version keeps the address in the one spelling and the directory's own beside it, so the directory
// still finds the account by the name it knows, and may send it again.
func TestSCIM_FilterFindsAccountStoredBeforeCanonicalization(t *testing.T) {
	const asProvisioned, id = "Elodie.Martin+HR@Example.com", "elodie"
	dsn := storetest.DSNAt(t, older.VersionLookedAt)
	before, err := pgx.Connect(t.Context(), dsn)
	require.NoError(t, err)
	for _, row := range []struct {
		sql  string
		with []any
	}{
		{`SELECT set_config('app.current_project_id', $1, false)`, []any{config.DefaultProjectIDFallback}},
		{`INSERT INTO projects (id, storage_scope_id, name, status, config_json, created_at_ms, updated_at_ms)
			VALUES ($1, $1, 'Acme', 'active', '{"branding":{"product_name":"Acme"}}', 1, 1)`, []any{config.DefaultProjectIDFallback}},
		{`INSERT INTO users (id, project_id, name, email, external_id, status, role, created_at_ms, updated_at_ms)
			VALUES ($1, $2, 'Elodie Martin', $3, 'hr-1', 'active', 'member', 1, 1)`, []any{id, config.DefaultProjectIDFallback, asProvisioned}},
		{`INSERT INTO audit_events (id, project_id, event_type, actor, target, success, details, occurred_at_ms)
			VALUES ('invited', $2, 'user_invited', 'scim', $1, TRUE, '{"source":"scim"}', 1)`, []any{id, config.DefaultProjectIDFallback}},
	} {
		_, err := before.Exec(t.Context(), row.sql, row.with...)
		require.NoError(t, err)
	}
	require.NoError(t, before.Close(t.Context()))
	require.NoError(t, postgres.Migrate(dsn))
	h, repo, token := newSCIMLoginAppAt(t, dsn)

	const filter = `/scim/v2/Users?filter=userName%20eq%20%22Elodie.Martin%2BHR@Example.com%22`
	find := func(when string) {
		t.Helper()
		list := scimReq(t, h, http.MethodGet, filter, token, "")
		require.Equal(t, http.StatusOK, list.Code, "%s: %s", when, list.Body)
		require.Contains(t, list.Body.String(), `"totalResults":1`, when)
		require.Contains(t, list.Body.String(), id, when)
	}
	find("after the move")
	require.Equal(t, []string{id}, scimHolders(t, repo, "elodie.martin@example.com"))

	put := scimReq(t, h, http.MethodPut, "/scim/v2/Users/"+id, token,
		`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"`+asProvisioned+`","active":true}`)
	require.Equal(t, http.StatusOK, put.Code, put.Body.String())
	require.Equal(t, []string{id}, scimHolders(t, repo, "elodie.martin@example.com"), "it is one account still")
	find("after it was sent again")
}

// A userName filter on a blank address names nobody: it must return an empty
// page, not fall through to an unfiltered list of every user.
func TestSCIM_BlankUserNameFilterMatchesNobody(t *testing.T) {
	h, _, token := newSCIMLoginApp(t)
	seed := scimReq(t, h, http.MethodPost, "/scim/v2/Users", token,
		`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"someone@example.com","active":true}`)
	require.Equal(t, http.StatusCreated, seed.Code, seed.Body.String())
	for _, value := range []string{"%20", "%20%20%20"} {
		list := scimReq(t, h, http.MethodGet, `/scim/v2/Users?filter=userName%20eq%20%22`+value+`%22`, token, "")
		if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), `"totalResults":0`) {
			t.Fatalf("filter userName eq %q: status = %d body=%s, want an empty page", value, list.Code, list.Body.String())
		}
	}
}

// A PATCH of userName stores the canonical form, like create and replace, and
// a value with no mailbox left once canonical is refused as an invalid value
// instead of being stored as "@example.com".
func TestSCIM_PatchStoresCanonicalAndRefusesUnusableAddresses(t *testing.T) {
	h, repo, token := newSCIMLoginApp(t)
	create := scimReq(t, h, http.MethodPost, "/scim/v2/Users", token,
		`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"first@example.com","active":true}`)
	if create.Code != http.StatusCreated {
		t.Fatalf("create: status = %d body=%s", create.Code, create.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(create.Body.Bytes(), &created); err != nil || created.ID == "" {
		t.Fatalf("decode create: %v %s", err, create.Body.String())
	}

	patch := scimReq(t, h, http.MethodPatch, "/scim/v2/Users/"+created.ID, token,
		`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"userName","value":"New.Name+HR@Example.com"}]}`)
	if patch.Code != http.StatusOK {
		t.Fatalf("patch: status = %d body=%s", patch.Code, patch.Body.String())
	}
	require.Equal(t, "new.name@example.com", scimAddress(t, repo, created.ID), "the address stored after the patch")

	for _, req := range []struct {
		method, path, body string
	}{
		{http.MethodPost, "/scim/v2/Users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"+x@example.com","active":true}`},
		{http.MethodPut, "/scim/v2/Users/" + created.ID, `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"+x@example.com","active":true}`},
		{http.MethodPatch, "/scim/v2/Users/" + created.ID, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"userName","value":"+x@example.com"}]}`},
	} {
		rec := scimReq(t, h, req.method, req.path, token, req.body)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"invalidValue"`) {
			t.Fatalf("%s %s with +x@example.com: status = %d body=%s, want 400 invalidValue", req.method, req.path, rec.Code, rec.Body.String())
		}
	}
	require.Equal(t, "new.name@example.com", scimAddress(t, repo, created.ID), "a refused write changes nothing")
}

// When a PATCH sets both userName and an explicit email, the email is what is
// stored, so only the email must be a usable address: an IdP whose userName
// is not an address still provisions the user.
func TestSCIM_PatchValidatesOnlyTheValueThatBecomesTheEmail(t *testing.T) {
	h, repo, token := newSCIMLoginApp(t)
	create := scimReq(t, h, http.MethodPost, "/scim/v2/Users", token,
		`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"first@example.com","active":true}`)
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(create.Body.Bytes(), &created); err != nil || created.ID == "" {
		t.Fatalf("create: status = %d body=%s", create.Code, create.Body.String())
	}

	patch := scimReq(t, h, http.MethodPatch, "/scim/v2/Users/"+created.ID, token,
		`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[`+
			`{"op":"replace","path":"userName","value":"jdoe"},`+
			`{"op":"replace","path":"emails[type eq \"work\"].value","value":"J.Doe@Example.com"}]}`)
	if patch.Code != http.StatusOK {
		t.Fatalf("patch: status = %d body=%s, want 200", patch.Code, patch.Body.String())
	}
	require.Equal(t, "j.doe@example.com", scimAddress(t, repo, created.ID), "the explicit email, canonical, is stored")
}
