package grant

import (
	"context"
	"errors"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// wordsTeller takes some mails and then fails, as writing does when the server goes away. With the first it runs
// meanwhile, inside the transaction that mails.
type wordsTeller struct {
	identity.Teller
	sent      atomic.Int64
	most      int64
	meanwhile func()
}

func (w *wordsTeller) Tell(ctx context.Context, kind string, about identity.Told) error {
	n := w.sent.Add(1)
	if n == 1 {
		w.meanwhile()
	}
	if n > w.most {
		return errors.New("the server goes away")
	}
	return w.Teller.Tell(ctx, kind, about)
}

func TestTwoAdminsAndOneProgram(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	service, _ := b.serves(ctx, t, "notes", "notes:read")
	acme := b.company(ctx, t, "Acme", nil)
	alice, in := wordsMember(ctx, t, b, acme, "alice")
	servers := []*Service{b.Service, b.second()}
	sayAs := func(server *Service, clientID, word string) error {
		_, err := server.SetForCompany(wordsAdmin(ctx), SaidByCompany{TenantID: acme, ClientID: clientID, Word: word})
		return err
	}
	said := []string{identity.ProgramAllowed, identity.ProgramRefused}

	// One allows while the other refuses: one word is written, and the other is told that somebody was there first.
	for i := range 8 {
		clientID := b.known(ctx, t, "both"+strconv.Itoa(i), identity.ProgramByAddress)
		errs := together(t, 2, func(side int) error { return sayAs(servers[side], clientID, said[(side+i)%2]) })
		won := 0
		if errs[0] != nil {
			won = 1
		}
		require.NoError(t, errs[won])
		benchRefused(t, errs[1-won], connect.CodeAborted, refusal.ProgramWordStale)
		seen, err := b.companyPrograms(ctx, acme, []string{clientID})
		require.NoError(t, err)
		require.NotNil(t, seen[0].Said)
		assert.Equal(t, said[(won+i)%2], seen[0].Said.Word, "the other reads what was written")
		assert.Equal(t, int64(1), seen[0].Said.Revision)
	}

	// The staff refuse while the company allows: whatever the order, nothing of it is live.
	for i := range 8 {
		clientID := b.known(ctx, t, "staff"+strconv.Itoa(i), identity.ProgramByAddress)
		b.acts(in, t, clientID, service.Resource)
		errs := together(t, 2, func(side int) error {
			if side == i%2 {
				return sayAs(servers[side], clientID, identity.ProgramAllowed)
			}
			_, err := servers[side].SetForProject(wordsStaff(ctx), "",
				SaidByProject{ClientID: clientID, Word: identity.ProgramRefused, Reason: "no"})
			return err
		})
		require.NoError(t, errs[0])
		require.NoError(t, errs[1])
		wordsNothingLive(ctx, t, b, clientID)
		seen, err := b.companyPrograms(ctx, acme, []string{clientID})
		require.NoError(t, err)
		require.NotNil(t, seen[0].Said)
		assert.Equal(t, identity.ProgramRefused, seen[0].Said.Word)
		assert.Empty(t, seen[0].Said.TenantID, "it is the staff who refuse, not the company")
	}

	// The same word sent twice is written once and mailed once.
	for i := range 8 {
		clientID := b.known(ctx, t, "twice"+strconv.Itoa(i), identity.ProgramByAddress)
		wordsAsked(ctx, t, b, acme, clientID, alice, b.now())
		endingTaken(t, b)
		errs := together(t, 2, func(side int) error { return sayAs(servers[side], clientID, identity.ProgramAllowed) })
		require.NoError(t, errs[0])
		require.NoError(t, errs[1])
		told := endingTaken(t, b)
		assert.Equal(t, 1, wordsLines(told, auditDecided))
		assert.Len(t, wordsMails(told, mailAnswered), 1)
	}
}

func TestACompanySeesOnlyItsOwnPrograms(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	service, _ := b.serves(ctx, t, "notes", "notes:read")
	acme, beta := b.company(ctx, t, "Acme", nil), b.company(ctx, t, "Beta", nil)
	alice, atAcme := wordsMember(ctx, t, b, acme, "alice")
	b.place(ctx, t, beta, alice, identity.RoleMember, identity.PlaceActive)
	atBeta, atHome := b.signedIn(ctx, t, alice, beta), b.signedIn(ctx, t, alice, "")
	carol, carolAtBeta := wordsMember(ctx, t, b, beta, "carol")
	programs := []string{
		b.known(ctx, t, "editor", identity.ProgramByAddress),
		b.known(ctx, t, "painter", identity.ProgramByAddress),
		b.known(ctx, t, "board", identity.ProgramByApp),
	}
	ofAcme := map[string]string{}
	var others []string // grants in the other company and in own spaces
	for _, clientID := range programs {
		mine, _ := b.acts(atAcme, t, clientID, service.Resource)
		ofAcme[clientID] = mine.ID
		for _, in := range []context.Context{atBeta, atHome, carolAtBeta} {
			g, _ := b.acts(in, t, clientID, service.Resource)
			others = append(others, g.ID)
		}
	}
	// What acme has nothing to do with: an app of beta's own, and programs that only beta or a person has.
	betasApp := b.known(ctx, t, "ledger", identity.ProgramByApp)
	b.exec(ctx, t, `UPDATE apps SET tenant_id = $2 WHERE client_id = $1`, betasApp, beta)
	betas := b.known(ctx, t, "writer", identity.ProgramByAddress)
	own := b.known(ctx, t, "reader", identity.ProgramByAddress)
	for clientID, in := range map[string]context.Context{betasApp: carolAtBeta, betas: atBeta, own: atHome} {
		g, _ := b.acts(in, t, clientID, service.Resource)
		others = append(others, g.ID)
	}
	standingSays(ctx, t, b, beta, programs[0], identity.ProgramAllowed)
	wordsAsked(ctx, t, b, beta, programs[1], carol, b.now())
	wordsAsked(ctx, t, b, beta, betas, carol, b.now())
	admin := wordsAdmin(ctx)
	before := wordsLive(ctx, t, b)
	endingTaken(t, b)

	listed, _, err := b.OfCompany(ctx, acme, false, "", 0)
	require.NoError(t, err)
	require.Len(t, listed, len(programs))
	for _, p := range listed {
		assert.Contains(t, programs, p.Program.ClientID)
		assert.Equal(t, 1, p.People, "those who act in this company alone")
		assert.Nil(t, p.Said, "what another company said is its own")
		assert.Empty(t, p.Asks)
		assert.Zero(t, p.Waiting)
	}
	assert.Empty(t, wordsOfCompany(ctx, t, b, acme, true))

	for _, id := range others {
		grants, _, err := b.GrantsOfCompany(admin, acme, Which{GrantID: id}, "", 0)
		require.NoError(t, err)
		assert.Empty(t, grants)
		count, err := b.EndForCompany(admin, acme, Which{GrantID: id}, "r")
		benchRefused(t, err, connect.CodeNotFound, refusal.ProgramGrantUnknown)
		assert.Zero(t, count)
	}
	_, err = b.EndForCompany(admin, acme, Which{GrantID: "no-such-grant"}, "r")
	benchRefused(t, err, connect.CodeNotFound, refusal.ProgramGrantUnknown)
	for _, which := range []Which{{UserID: carol}, {ClientID: betas}, {ClientID: betasApp}, {ClientID: own}} {
		grants, _, err := b.GrantsOfCompany(admin, acme, which, "", 0)
		require.NoError(t, err)
		assert.Empty(t, grants)
		count, err := b.EndForCompany(admin, acme, which, "r")
		require.NoError(t, err)
		assert.Zero(t, count)
	}
	for _, clientID := range []string{betasApp, "reg_none"} {
		for _, word := range []string{identity.ProgramAllowed, identity.ProgramRefused, ""} {
			_, err := b.SetForCompany(admin, SaidByCompany{TenantID: acme, ClientID: clientID, Word: word})
			require.Error(t, err, "%q of %s", word, clientID)
			benchRefused(t, err, connect.CodeNotFound, refusal.ProgramUnknown)
		}
	}
	told := endingTaken(t, b)
	assert.Empty(t, told.events)
	assert.Empty(t, told.mails)
	assert.Equal(t, before, wordsLive(ctx, t, b))

	grants, _, err := b.GrantsOfCompany(admin, acme, Which{}, "", 0)
	require.NoError(t, err)
	require.Len(t, grants, len(programs))
	for _, g := range grants {
		assert.Equal(t, ofAcme[g.Grant.ClientID], g.Grant.ID)
		assert.Equal(t, alice, g.Grant.UserID)
		assert.Empty(t, g.Grant.MadeFrom, "no network")
		assert.Empty(t, g.Grant.Proofs)
		assert.Empty(t, g.Grant.ClientRequestID)
	}

	// What acme refuses, and ends, is acme's alone.
	_, err = b.SetForCompany(admin, SaidByCompany{TenantID: acme, ClientID: programs[0], Word: identity.ProgramRefused})
	require.NoError(t, err)
	count, err := b.EndForCompany(admin, acme, Which{All: true}, "")
	require.NoError(t, err)
	assert.Equal(t, len(programs)-1, count)
	assert.Equal(t, before-len(programs), wordsLive(ctx, t, b))
	theirs, err := b.companyPrograms(ctx, beta, programs[:2])
	require.NoError(t, err)
	assert.Equal(t, identity.ProgramAllowed, theirs[0].Said.Word)
	assert.Equal(t, 1, theirs[1].Waiting)
}

func TestARefusalOfThousandsIsSaidOnce(t *testing.T) {
	t.Parallel()
	const crowd = 1200
	b, ctx := newBench(t)
	service, secret := b.serves(ctx, t, "notes", "notes:read")
	editor := b.known(ctx, t, "editor", identity.ProgramByAddress)
	acme, beta := b.company(ctx, t, "Acme", nil), b.company(ctx, t, "Beta", nil)
	// The three of acme who renew have the oldest grants, which puts them in the last lot, and ids that the sweep comes
	// to first.
	grantOf := func(tenantID, name string) (string, Tokens) {
		userID, in := wordsMember(ctx, t, b, tenantID, name)
		_, tokens := b.acts(in, t, editor, service.Resource, func(g *identity.ProgramGrant) {
			if tenantID == acme {
				g.ID, g.MadeAtMs = "aaa-"+name, benchAt-benchMinute
			}
		})
		return userID, tokens
	}
	_, alice := grantOf(acme, "alice")
	_, bob := grantOf(acme, "bob")
	carolID, carol := grantOf(acme, "carol")
	_, dave := grantOf(beta, "dave")
	wordsCrowd(ctx, t, b, acme, editor, service.Resource, crowd)
	endingTaken(t, b)
	renews := func(ctx context.Context, tokens Tokens) error {
		_, err := b.Renew(ctx, Credentials{ClientID: editor, Network: benchNetwork}, tokens.Refresh, "", nil)
		return err
	}

	var daves error
	deps := b.d
	deps.Teller = &wordsTeller{Teller: deps.Teller, most: mostInALot, meanwhile: func() {
		within, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		daves = renews(within, dave)
	}}
	broken := New(deps)
	refused := SaidByCompany{TenantID: acme, ClientID: editor, Word: identity.ProgramRefused, Note: "It was retired."}
	errs := together(t, 3, func(side int) error {
		switch side {
		case 1:
			return renews(ctx, alice)
		case 2:
			return renews(ctx, bob)
		}
		_, err := broken.SetForCompany(wordsAdmin(ctx), refused)
		return err
	})
	require.ErrorContains(t, errs[0], "the server goes away")
	for _, err := range errs[1:] {
		if err != nil {
			assert.NotContains(t, err.Error(), "SQLSTATE", "the database gave up on a renewal")
		}
	}
	require.NoError(t, daves, "another company's people wait for no lock")

	// The word stands, and whoever is left is shut out although their rows are live.
	all := crowd + 4
	assert.Equal(t, all-mostInALot, wordsLive(ctx, t, b))
	assert.Contains(t, b.alive(ctx, t, carolID), "aaa-carol")
	var no *identity.Refusal
	require.ErrorAs(t, renews(ctx, carol), &no)
	b.clock.Add(toldMs + 1)
	worth, err := wordsAsks(ctx, b, service.ID, secret, carol.Access)
	require.NoError(t, err)
	assert.False(t, worth.Active)

	swept, err := b.SweepGrants(ctx)
	require.NoError(t, err)
	assert.Positive(t, swept)
	assert.Equal(t, endedShutOut, endingRead(ctx, t, b, "aaa-carol").EndedWhy)
	assert.Equal(t, all-mostInALot-swept, wordsLive(ctx, t, b))
	require.Greater(t, wordsLive(ctx, t, b), 1, "one run of the sweep has not ended them all")

	_, err = b.SetForCompany(wordsAdmin(ctx), refused)
	require.NoError(t, err)
	assert.Equal(t, 1, wordsLive(ctx, t, b), "dave of the other company alone")
	told := endingTaken(t, b)
	assert.Equal(t, 1, wordsLines(told, auditDecided), "the refusal is said once")
	assert.Len(t, wordsMails(told, mailEnded), crowd+3, "and each is told once")
}
