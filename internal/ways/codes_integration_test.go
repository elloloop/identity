package ways

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// codesStoredNames are codesNames whose accounts are those of the database.
type codesStoredNames struct {
	*codesNames
	identifiers *store.Identifiers
}

func (c codesStoredNames) Of(ctx context.Context, userID string) ([]identity.Identifier, error) {
	return c.identifiers.Of(ctx, userID)
}

type codesStoredAccounts struct {
	identity.Accounts
	identifiers *store.Identifiers
}

func (c codesStoredAccounts) Holder(ctx context.Context, n identity.Name) (*identity.Identifier, error) {
	held, err := c.identifiers.Holders(ctx, []identity.Name{n}, false)
	if err != nil || len(held) == 0 {
		return nil, err
	}
	return &held[0], nil
}

type codesStoredRules struct {
	identity.Rules
	domains *store.Domains
}

func (c codesStoredRules) Controller(ctx context.Context, domain string) (*identity.Controller, error) {
	control, err := c.domains.Control(ctx, domain)
	if err != nil || control == nil {
		return nil, err
	}
	return &identity.Controller{TenantID: control.TenantID, Domain: domain}, nil
}

// newCodesStored is a codesWorld on the real database, in a new project with two accounts that have no names yet.
func newCodesStored(t *testing.T) (w *codesWorld, db *store.DB, ctx context.Context) {
	t.Helper()
	db, ctx = storetest.New(t)
	storetest.Accounts(ctx, t, db, 2)
	ctx = identity.WithProject(ctx, identity.Project{
		ID: identity.ProjectOf(ctx).ID, Look: identity.ProjectLook{LinkBase: codesBase},
	})

	w = newCodesWorld()
	w.Names = codesStoredNames{codesNames: w.names, identifiers: store.NewIdentifiers(db)}
	w.Accounts = codesStoredAccounts{identifiers: store.NewIdentifiers(db)}
	w.Rules = codesStoredRules{domains: store.NewDomains(db)}
	w.proofs = store.NewSessionProofs(db)
	return w, db, ctx
}

// codesHolds gives an account an address it proved, and returns the id of the row.
func codesHolds(ctx context.Context, t *testing.T, db *store.DB, userID, address, domain string, isMain bool) string {
	t.Helper()
	row := identity.Identifier{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: userID,
		Kind: identity.KindEmail, Value: address, Address: address, Domain: domain,
		Use: identity.ForSignIn, IsMain: isMain, State: identity.IdentifierActive, AddedAtMs: codesNow, ProvedAtMs: codesNow,
	}
	added, err := store.NewIdentifiers(db).Insert(ctx, row)
	require.NoError(t, err)
	require.True(t, added)
	return row.ID
}

// codesSession opens a session of an account by one way, and returns the context of a call in it.
func codesSession(ctx context.Context, t *testing.T, db *store.DB, userID string, by identity.SessionProof) context.Context {
	t.Helper()
	by.ProjectID, by.SID, by.AttemptID, by.ProvedAtMs = identity.ProjectOf(ctx).ID, identity.NewID(), identity.NewID(), codesNow
	require.NoError(t, store.NewSessions(db).Insert(ctx, store.SessionRow{
		ID: identity.NewID(), ProjectID: by.ProjectID, SID: by.SID, UserID: userID, CreatedAtMs: codesNow,
	}))
	require.NoError(t, store.NewSessionProofs(db).Insert(ctx, []identity.SessionProof{by}))
	return identity.WithCaller(ctx, identity.Caller{UserID: userID, SID: by.SID})
}

func TestCodesFromAskToCheck(t *testing.T) {
	t.Parallel()

	w, db, ctx := newCodesStored(t)
	attempts := store.NewProofAttempts(db)
	codesHolds(ctx, t, db, storetest.AccountID(ctx, 1), "alice@mail.example", "mail.example", true)

	// begin asks for a code as a caller does, and gives the attempt as the table has it with what was sent.
	begin := func(t *testing.T, st identity.Start) (identity.ProofAttempt, identity.Asked, map[string]string) {
		t.Helper()
		a := w.attempt(ctx, t, identity.NewID(), identity.ProofSignIn, st)
		require.NoError(t, attempts.Insert(ctx, a))
		asked, err := w.prover(t, st.Way).Ask(ctx, a, st)
		require.NoError(t, err)
		written, err := attempts.Asked(ctx, asked.Attempt, codesNow)
		require.NoError(t, err)
		require.True(t, written)
		row, err := attempts.Get(ctx, a.ProjectID, a.ID)
		require.NoError(t, err)
		require.NotNil(t, row)
		return *row, asked, w.teller.last(t).secret
	}

	for _, c := range []struct {
		name string
		st   identity.Start
		from string
		want identity.Name
	}{
		{
			"a mail",
			identity.Start{Way: identity.WayEmailCode, Address: "Alice@Mail.example", RedirectURI: codesReturn},
			codesFrom,
			identity.Name{Kind: identity.KindEmail, Value: "alice@mail.example", Address: "alice@mail.example", Domain: "mail.example"},
		},
		{
			"a text",
			identity.Start{Way: identity.WayPhoneCode, Address: "+1 555 0100"},
			"+15550199",
			identity.Name{Kind: identity.KindPhone, Value: codesNumber, Address: codesNumber},
		},
	} {
		// One after the other: both read what the one Teller was handed last.
		t.Run(c.name, func(t *testing.T) {
			row, asked, secret := begin(t, c.st)
			other, _, others := begin(t, c.st)
			prover, code := w.prover(t, c.st.Way), secret["code"]

			proven, err := prover.Check(ctx, row, identity.Answer{Code: code})
			require.NoError(t, err)
			assert.Equal(t, identity.Proven{Way: c.st.Way, Names: []identity.Name{c.want}}, proven, "a name, and nobody's account")

			for name, wrong := range map[string]struct {
				row    identity.ProofAttempt
				answer identity.Answer
			}{
				"the code of the other attempt": {other, identity.Answer{Code: codesUnlike(code, others["code"])}},
				"a wrong code":                  {row, identity.Answer{Code: codesOther(code)}},
				"an empty one":                  {row, identity.Answer{}},
				"a link's secret as the code":   {row, identity.Answer{Code: secret["link"]}},
				"the code as a link's secret":   {row, identity.Answer{LinkSecret: code}},
			} {
				proven, err := prover.Check(ctx, wrong.row, wrong.answer)
				assert.Equal(t, refuse(refusal.CodeWrong), err, "%s: one code and one sentence", name)
				assert.Zero(t, proven, name)
			}

			assert.Equal(t, &identity.CodeSent{Shown: c.st.Address, Digits: 6, From: c.from}, asked.Sent)
			challenge, err := kept[codeChallenge](row)
			require.NoError(t, err)
			assert.Equal(t, c.want.Address, challenge.Address)
			// Without the name, as any six digits may turn up in a number.
			challenge.Address = ""
			left, err := json.Marshal([]any{row.SecretSHA256, challenge})
			require.NoError(t, err)
			for what, unsaid := range secret {
				assert.NotContains(t, string(left), unsaid, "the attempt has no %s", what)
			}
			assert.Zero(t, w.logs.Len(), "nothing is logged of a code that went out")
		})
	}
}

func TestTheMessageSaysWhatTheCodeDoes(t *testing.T) {
	t.Parallel()

	w, db, ctx := newCodesStored(t)
	alice, bob := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2)
	codesHolds(ctx, t, db, alice, "alice@mail.example", "mail.example", true)
	work := codesHolds(ctx, t, db, alice, "alice@acme.example", "acme.example", false)
	codesHolds(ctx, t, db, bob, "bob@acme.example", "acme.example", true)

	project := identity.ProjectOf(ctx).ID
	acme := identity.Tenant{
		ID: identity.NewID(), ProjectID: project, Name: "Acme", Status: "claimed", CreatedAtMs: codesNow, UpdatedAtMs: codesNow,
	}
	require.NoError(t, store.NewTenants(db).Add(ctx, acme))
	added, err := store.NewDomains(db).Add(ctx, identity.Domain{
		ID: identity.NewID(), ProjectID: project, TenantID: acme.ID, Domain: "acme.example",
		VerificationMethod: "dns_txt", Status: "verified", VerifiedAtMs: codesNow, CreatedAtMs: codesNow, UpdatedAtMs: codesNow,
	})
	require.NoError(t, err)
	require.True(t, added)

	mail := func(ctx context.Context, use, address, tenantID string) (codesMade, identity.Asked) {
		asked, err := w.ask(ctx, t, identity.NewID(), use, identity.Start{
			Way: identity.WayEmailCode, Address: address, TenantID: tenantID,
		})
		require.NoError(t, err)
		return w.teller.last(t), asked
	}

	made, _ := mail(ctx, identity.ProofSignIn, "bob@acme.example", "")
	assert.Equal(t, "sign_in_code", made.kind)
	assert.NotContains(t, made.about.Fields, "account")

	// Whoever reads the company's mail can open this session. Her main address is not the company's to learn.
	byAlice := codesSession(ctx, t, db, alice, identity.SessionProof{Way: identity.WayEmailCode, IdentifierID: work})
	shown := identity.Hidden(identity.KindEmail, "alice@acme.example")
	var answers []identity.Asked
	for _, c := range []struct{ address, kind, account string }{
		{"new@beta.example", "add_address_code", shown},
		{"bob@acme.example", "merge_code", shown},
		{"alice@mail.example", "sign_in_code", ""},
	} {
		made, asked := mail(byAlice, identity.ProofOneCall, c.address, "")

		assert.Equal(t, c.kind, made.kind, c.address)
		assert.Equal(t, c.account, made.about.Fields["account"], c.address)
		require.NotNil(t, asked.Sent, c.address)
		assert.Equal(t, identity.Hidden(identity.KindEmail, c.address), asked.Sent.Shown, c.address)

		// What is left is what the app is told besides the address it typed.
		asked.Attempt, asked.Sent.Shown = identity.ProofAttempt{}, ""
		answers = append(answers, asked)
	}
	assert.Equal(t, answers[0], answers[1], "an address somebody has reads as one nobody has")
	assert.Equal(t, answers[0], answers[2])

	byPasskey := codesSession(ctx, t, db, alice, identity.SessionProof{Way: identity.WayPasskey, CredentialID: "passkey-1"})
	for address, kind := range map[string]string{"new@beta.example": "add_address_code", "bob@acme.example": "merge_code"} {
		made, _ := mail(byPasskey, identity.ProofOneCall, address, "")
		assert.Equal(t, kind, made.kind, address)
		assert.NotContains(t, made.about.Fields, "account", "%s: a passkey names no address", address)
	}

	made, _ = mail(ctx, identity.ProofSignIn, "bob@acme.example", acme.ID)
	assert.Equal(t, acme.ID, made.about.TenantID, "the company of the address")
	made, _ = mail(ctx, identity.ProofSignIn, "alice@mail.example", acme.ID)
	assert.Empty(t, made.about.TenantID, "a company that has nothing to do with it")
}
