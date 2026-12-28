package grant

import (
	"context"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/grant/document"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// wordsStatements counts the statements that are sent to the database.
type wordsStatements struct{ sent atomic.Int64 }

func (s *wordsStatements) into(config *pgxpool.Config) { config.ConnConfig.Tracer = s }

func (s *wordsStatements) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	s.sent.Add(1)
	return ctx
}

func (*wordsStatements) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// wordsAsked writes that somebody asked a company for a program.
func wordsAsked(ctx context.Context, t *testing.T, b *bench, tenantID, clientID, userID string, atMs int64) {
	t.Helper()
	added, err := store.NewProgramAsks(b.db).Add(ctx, identity.ProgramAsk{
		ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, ClientID: clientID, UserID: userID, AskedAtMs: atMs,
	})
	require.NoError(t, err)
	require.True(t, added)
}

// wordsOfCompany lists the client ids of the programs a company has to do with, on one page.
func wordsOfCompany(ctx context.Context, t *testing.T, b *bench, tenantID string, waiting bool) []string {
	t.Helper()
	programs, next, err := b.OfCompany(ctx, tenantID, waiting, "", 0)
	require.NoError(t, err)
	require.Empty(t, next)
	ids := []string{}
	for _, p := range programs {
		ids = append(ids, p.Program.ClientID)
	}
	return ids
}

// wordsMember adds a person with a place in a company, and signs them in there.
func wordsMember(ctx context.Context, t *testing.T, b *bench, tenantID, name string) (string, context.Context) {
	t.Helper()
	userID := b.person(ctx, t, name)
	b.place(ctx, t, tenantID, userID, identity.RoleMember, identity.PlaceActive)
	return userID, b.signedIn(ctx, t, userID, tenantID)
}

func TestOfCompany(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	service, _ := b.serves(ctx, t, "notes", "notes:read")
	acme, beta := b.company(ctx, t, "Acme", nil), b.company(ctx, t, "Beta", nil)
	alice, in := wordsMember(ctx, t, b, acme, "alice")
	granted := b.known(ctx, t, "editor", identity.ProgramByAddress)
	said := b.known(ctx, t, "board", identity.ProgramByApp)
	asked := b.known(ctx, t, "painter", identity.ProgramByAddress)
	betas := b.known(ctx, t, "writer", identity.ProgramByAddress)
	own := b.known(ctx, t, "reader", identity.ProgramByAddress)
	b.acts(in, t, granted, service.Resource)
	b.acts(b.signedIn(ctx, t, alice, ""), t, own, service.Resource)
	standingSays(ctx, t, b, acme, said, identity.ProgramAllowed)
	standingSays(ctx, t, b, beta, betas, identity.ProgramAllowed)
	standingSays(ctx, t, b, acme, granted, identity.ProgramAllowed) // One that is there twice over is listed once.
	wordsAsked(ctx, t, b, acme, asked, alice, b.now())

	all := slices.Sorted(slices.Values([]string{granted, said, asked}))
	assert.Equal(t, all, wordsOfCompany(ctx, t, b, acme, false))
	assert.Equal(t, []string{asked}, wordsOfCompany(ctx, t, b, acme, true))

	var paged []string
	cursor := ""
	for range len(all) + 1 {
		programs, next, err := b.OfCompany(ctx, acme, false, cursor, 1)
		require.NoError(t, err)
		require.Len(t, programs, 1)
		paged = append(paged, programs[0].Program.ClientID)
		if cursor = next; cursor == "" {
			break
		}
	}
	assert.Equal(t, all, paged)

	_, _, err := b.OfCompany(ctx, acme, false, "??", 0)
	benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramCursorInvalid)
	_, _, err = b.OfCompany(ctx, "", false, "", 0)
	require.ErrorIs(t, err, errNoCompany)
}

func TestCompanyPrograms(t *testing.T) {
	t.Parallel()
	statements := &wordsStatements{}
	b, ctx := newBench(t, statements.into)
	service, _ := b.serves(ctx, t, "notes", "notes:read", "notes:write")
	acme := b.company(ctx, t, "Acme", nil)
	_, in := wordsMember(ctx, t, b, acme, "alice")
	editor := b.known(ctx, t, "editor", identity.ProgramByAddress)
	board := b.known(ctx, t, "board", identity.ProgramByApp)
	gone := "https://gone.example.com/program.json"
	b.acts(in, t, editor, service.Resource)
	b.exec(ctx, t, `UPDATE program_grants SET last_used_at_ms = $2 WHERE client_id = $1`, editor, benchAt+7)
	standingSays(ctx, t, b, acme, gone, identity.ProgramRefused)
	word := identity.ProgramWord{
		ProjectID: identity.ProjectOf(ctx).ID, TenantID: acme, ClientID: editor, Word: identity.ProgramAllowed,
		Reach: []byte(`[{"resource":"` + service.Resource + `","scopes":["notes:read"]}]`), SetBy: "admin-1", SetAtMs: b.now(),
	}
	written, err := b.d.Words.Put(ctx, word, 0)
	require.NoError(t, err)
	require.True(t, written)
	storetest.Accounts(ctx, t, b.db, mostAsksShown+1)
	for i := 1; i <= mostAsksShown+1; i++ {
		wordsAsked(ctx, t, b, acme, editor, storetest.AccountID(ctx, i), benchAt+int64(i))
	}

	seen, err := b.companyPrograms(ctx, acme, []string{editor, gone, board})
	require.NoError(t, err)
	require.Len(t, seen, 3)
	one := seen[0]
	assert.Equal(t, editor, one.Program.ClientID)
	assert.Equal(t, "editor", one.Program.Name)
	require.NotNil(t, one.Said)
	assert.Equal(t, identity.ProgramAllowed, one.Said.Word)
	assert.Equal(t, []identity.ProgramReach{{Resource: service.Resource, Scopes: []string{"notes:read"}}}, one.Reach)
	assert.Equal(t, 1, one.People)
	assert.Equal(t, benchAt+7, one.LastUsedAtMs)
	require.Len(t, one.Asks, mostAsksShown)
	assert.Equal(t, storetest.AccountID(ctx, mostAsksShown+1), one.Asks[0].UserID, "the newest first")
	assert.Equal(t, mostAsksShown+1, one.Waiting)

	assert.Equal(t, ShownProgram{ClientID: gone, Name: gone}, seen[1].Program)
	require.NotNil(t, seen[1].Said)
	assert.Equal(t, identity.ProgramRefused, seen[1].Said.Word)

	assert.Nil(t, seen[2].Said)
	assert.Zero(t, seen[2].People)
	assert.Zero(t, seen[2].Waiting)

	staffs := identity.ProgramWord{
		ProjectID: identity.ProjectOf(ctx).ID, ClientID: editor, Word: identity.ProgramRefused, Note: "of the staff alone",
		SetBy: "staff-1", SetAtMs: b.now(),
	}
	written, err = b.d.Words.Put(ctx, staffs, 0)
	require.NoError(t, err)
	require.True(t, written)
	seen, err = b.companyPrograms(ctx, acme, []string{editor})
	require.NoError(t, err)
	assert.Equal(t, &identity.ProgramWord{
		ProjectID: identity.ProjectOf(ctx).ID, ClientID: editor, Word: identity.ProgramRefused, Revision: 1,
	}, seen[0].Said, "the staff stand above the company, and nothing of what they wrote is told")
	assert.Nil(t, seen[0].Reach)

	ids := []string{editor}
	for i := range 49 {
		id := b.known(ctx, t, "more"+strconv.Itoa(i), identity.ProgramByAddress)
		standingSays(ctx, t, b, acme, id, identity.ProgramAllowed)
		ids = append(ids, id)
	}
	sent := func(ids []string) int64 {
		before := statements.sent.Load()
		_, err := b.companyPrograms(ctx, acme, ids)
		require.NoError(t, err)
		return statements.sent.Load() - before
	}
	assert.Equal(t, sent(ids[:2]), sent(ids), "fifty are read as two are")
}

func TestSetForCompany(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	service, _ := b.serves(ctx, t, "notes", "notes:read", "notes:write")
	acme, beta := b.company(ctx, t, "Acme", nil), b.company(ctx, t, "Beta", nil)
	alice, aliceIn := wordsMember(ctx, t, b, acme, "alice")
	bob, bobIn := wordsMember(ctx, t, b, acme, "bob")
	editor := b.known(ctx, t, "editor", identity.ProgramByAddress)
	admin := wordsAdmin(ctx)

	seen, err := b.SetForCompany(admin, SaidByCompany{TenantID: acme, ClientID: editor, Word: identity.ProgramAllowed})
	require.NoError(t, err)
	require.NotNil(t, seen.Said)
	assert.Equal(t, identity.ProgramAllowed, seen.Said.Word)
	assert.Equal(t, int64(1), seen.Said.Revision)
	assert.Equal(t, "admin-1", seen.Said.SetBy)
	assert.Empty(t, seen.Reach)

	left := []identity.ProgramReach{{Resource: service.Resource, Scopes: []string{"notes:read"}}}
	narrowed := SaidByCompany{TenantID: acme, ClientID: editor, Word: identity.ProgramAllowed, Reach: left}
	_, err = b.SetForCompany(admin, narrowed)
	benchRefused(t, err, connect.CodeAborted, refusal.ProgramWordStale)
	narrowed.ExpectedRevision = 1
	seen, err = b.SetForCompany(admin, narrowed)
	require.NoError(t, err)
	assert.Equal(t, left, seen.Reach)
	endingTaken(t, b)
	_, err = b.SetForCompany(admin, narrowed)
	require.NoError(t, err, "what stands already is said again")
	assert.Zero(t, wordsLines(endingTaken(t, b), auditDecided), "and is written down once")

	seen, err = b.SetForCompany(admin, SaidByCompany{TenantID: acme, ClientID: editor, ExpectedRevision: 2})
	require.NoError(t, err)
	assert.Nil(t, seen.Said)
	assert.Empty(t, seen.Reach)

	unmet := "https://late.example.com/program.json"
	b.hosts.documents[unmet] = document.Document{Name: "late", Host: "late.example.com", RedirectURIs: []string{benchHere}, AuthMethod: AuthNone}
	seen, err = b.SetForCompany(admin, SaidByCompany{TenantID: acme, ClientID: unmet, Word: identity.ProgramAllowed})
	require.NoError(t, err)
	assert.Equal(t, "late", seen.Program.Name, "allowed before anybody asked for it")

	script := b.known(ctx, t, "script", identity.ProgramByRegistration)
	betas := b.known(ctx, t, "board", identity.ProgramByApp)
	b.exec(ctx, t, `UPDATE apps SET tenant_id = $2 WHERE client_id = $1`, betas, beta)
	no := identity.ProgramRefused
	for name, wrong := range map[string]struct {
		said   SaidByCompany
		code   connect.Code
		reason refusal.Reason
	}{
		"one that registered itself, allowed": {SaidByCompany{ClientID: script, Word: identity.ProgramAllowed}, connect.CodeFailedPrecondition, refusal.ProgramWordNotByName},
		"one that registered itself, refused": {SaidByCompany{ClientID: script, Word: no}, connect.CodeFailedPrecondition, refusal.ProgramWordNotByName},
		"another company's app":               {SaidByCompany{ClientID: betas, Word: no}, connect.CodeNotFound, refusal.ProgramUnknown},
		"nothing there":                       {SaidByCompany{ClientID: "reg_none", Word: no}, connect.CodeNotFound, refusal.ProgramUnknown},
		"the word of the staff":               {SaidByCompany{ClientID: editor, Word: identity.ProgramVouched}, connect.CodeInvalidArgument, refusal.ProgramWordInvalid},
		"a reach with a refusal":              {SaidByCompany{ClientID: editor, Word: no, Reach: left}, connect.CodeInvalidArgument, refusal.ProgramWordInvalid},
		"a scope no service has": {SaidByCompany{
			ClientID: editor, Word: identity.ProgramAllowed,
			Reach: []identity.ProgramReach{{Resource: service.Resource, Scopes: []string{"notes:delete"}}},
		}, connect.CodeInvalidArgument, refusal.ProgramWordInvalid},
		"a note nobody can see": {SaidByCompany{ClientID: editor, Word: no, Note: "a\x00b"}, connect.CodeInvalidArgument, refusal.ProgramNoteInvalid},
	} {
		wrong.said.TenantID = acme
		_, err := b.SetForCompany(admin, wrong.said)
		require.Error(t, err, name)
		benchRefused(t, err, wrong.code, wrong.reason)
	}
	_, err = b.SetForCompany(admin, SaidByCompany{ClientID: editor, Word: no})
	require.ErrorIs(t, err, errNoCompany)

	b.acts(aliceIn, t, editor, service.Resource)
	b.acts(bobIn, t, editor, service.Resource)
	wordsAsked(ctx, t, b, acme, editor, alice, b.now())
	endingTaken(t, b)
	note := "Our notes stay here."
	seen, err = b.SetForCompany(admin, SaidByCompany{TenantID: acme, ClientID: editor, Word: no, Note: note})
	require.NoError(t, err)
	assert.Zero(t, seen.People)
	assert.Zero(t, seen.Waiting)
	assert.Empty(t, b.alive(ctx, t, alice))
	assert.Empty(t, b.alive(ctx, t, bob))
	told := endingTaken(t, b)
	ended := wordsMails(told, mailEnded)
	require.Len(t, ended, 2)
	for _, mail := range ended {
		assert.Equal(t, note, mail.About.Fields["reason"])
	}
	answered := wordsMails(told, mailAnswered)
	require.Len(t, answered, 1)
	assert.Equal(t, alice, answered[0].About.UserID)
	assert.Equal(t, no, answered[0].About.Fields["what"])
	assert.Equal(t, note, answered[0].About.Fields["reason"])
}

func TestSetForCompanyRaces(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	service, _ := b.serves(ctx, t, "notes", "notes:read")
	acme := b.company(ctx, t, "Acme", nil)
	_, in := wordsMember(ctx, t, b, acme, "alice")
	refuses := func(clientID string) error {
		_, err := b.SetForCompany(wordsAdmin(ctx), SaidByCompany{TenantID: acme, ClientID: clientID, Word: identity.ProgramRefused})
		return err
	}
	answers := func(asked benchAsked, revision int64) error {
		_, err := b.Answer(in, Answer{
			RequestID: asked.RequestID, ExpectedRevision: revision, Yes: true, TenantID: acme, Scopes: []string{"notes:read"},
		})
		return err
	}
	begun := func(name string) (benchAsked, int64) {
		clientID := b.known(ctx, t, name, identity.ProgramByAddress)
		asked := b.begins(ctx, t, clientID, service.Resource, "notes:read")
		shown, err := b.Look(in, asked.RequestID, "")
		require.NoError(t, err)
		return asked, shown.Revision
	}
	control, revision := begun("control")
	require.NoError(t, answers(control, revision), "with nobody refusing, the yes of these races is taken")

	for i := range 8 {
		open, revision := begun("answered" + strconv.Itoa(i))
		traded := b.known(ctx, t, "traded"+strconv.Itoa(i), identity.ProgramByAddress)
		asked, code := endingAnswered(in, t, b, traded, service.Resource)

		for clientID, yes := range map[string]func() error{
			open.ClientID: func() error { return answers(open, revision) },
			traded: func() error {
				_, err := endingTrades(ctx, b, asked, code)
				return err
			},
		} {
			errs := together(t, 2, func(i int) error {
				if i == 0 {
					return yes()
				}
				return refuses(clientID)
			})
			require.NoError(t, errs[1])
			if errs[0] != nil {
				assert.NotContains(t, errs[0].Error(), "SQLSTATE", "the database gave up on one of the two")
			}
			wordsNothingLive(ctx, t, b, clientID)
		}
	}
}

func TestSetForCompanyWhileSomebodyAsks(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	service, _ := b.serves(ctx, t, "notes", "notes:read")
	acme := b.company(ctx, t, "Acme", func(rule *identity.TenantRule) {
		rule.Programs = questionMerged(rule.Programs, "allowed", identity.ProgramsListed)
	})
	alice, in := wordsMember(ctx, t, b, acme, "alice")
	for i := range 8 {
		clientID := b.known(ctx, t, "asked"+strconv.Itoa(i), identity.ProgramByAddress)
		open := b.begins(ctx, t, clientID, service.Resource, "notes:read")
		_, err := b.Look(in, open.RequestID, "")
		require.NoError(t, err)
		endingTaken(t, b)

		errs := together(t, 2, func(side int) error {
			if side == 0 {
				return b.AskTenant(in, open.RequestID, acme, "")
			}
			_, err := b.SetForCompany(wordsAdmin(ctx), SaidByCompany{TenantID: acme, ClientID: clientID, Word: identity.ProgramRefused})
			return err
		})
		require.NoError(t, errs[1])
		wordsNothingLive(ctx, t, b, clientID)
		answered := len(wordsMails(endingTaken(t, b), mailAnswered))
		waits := b.text(ctx, t, `SELECT count(*)::text FROM program_asks WHERE client_id = $1 AND user_id = $2`, clientID, alice)
		if errs[0] != nil {
			assert.NotContains(t, errs[0].Error(), "SQLSTATE", "the database gave up on one of the two")
			assert.Zero(t, answered)
			assert.Equal(t, "0", waits)
			continue
		}
		assert.Equal(t, 1, answered, "who asked was answered")
		assert.Equal(t, "0", waits)
	}
}

func TestGoodReach(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	notes, _ := b.serves(ctx, t, "notes", "notes:read", "notes:write")
	mail, _ := b.serves(ctx, t, "mail", "mail:read")
	services, err := b.services(ctx)
	require.NoError(t, err)

	for _, good := range [][]identity.ProgramReach{
		nil,
		{{Resource: notes.Resource}},
		{{Resource: notes.Resource, Scopes: []string{"notes:read", "notes:write"}}, {Resource: mail.Resource}},
	} {
		require.NoError(t, goodReach(good, services))
	}
	for name, wrong := range map[string][]identity.ProgramReach{
		"no such service":          {{Resource: "https://none.example.com"}},
		"one twice":                {{Resource: notes.Resource}, {Resource: notes.Resource}},
		"a scope of another":       {{Resource: notes.Resource, Scopes: []string{"mail:read"}}},
		"one scope twice":          {{Resource: notes.Resource, Scopes: []string{"notes:read", "notes:write", "notes:read"}}},
		"good, and then one wrong": {{Resource: mail.Resource}, {Resource: notes.Resource, Scopes: []string{"x-none"}}},
	} {
		err := goodReach(wrong, services)
		require.Error(t, err, name)
		benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramWordInvalid)
		assert.NotContains(t, err.Error(), "none", "what nobody has checked is not repeated")
	}
}

func TestGrantsOfCompany(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	s := newEndingScene(ctx, t, b, 1)
	listed := func(which Which) []string {
		grants, next, err := b.GrantsOfCompany(wordsAdmin(ctx), s.acme, which, "", 0)
		require.NoError(t, err)
		require.Empty(t, next)
		ids := []string{}
		for _, g := range grants {
			ids = append(ids, g.Grant.ID)
			assert.Empty(t, g.Grant.MadeFrom)
			assert.Empty(t, g.Grant.Proofs)
			assert.Empty(t, g.Grant.ClientRequestID)
		}
		return ids
	}
	ids := func(names ...string) []string {
		out := []string{}
		for _, name := range names {
			out = append(out, s.grants[name].ID)
		}
		return out
	}
	assert.ElementsMatch(t, ids("acme", "app", "builder", "bob acme"), listed(Which{}))
	assert.ElementsMatch(t, ids("acme", "builder", "bob acme"), listed(Which{ClientID: s.editor}))
	assert.ElementsMatch(t, ids("bob acme"), listed(Which{UserID: s.bob}))
	assert.ElementsMatch(t, ids("acme", "builder"), listed(Which{ClientID: s.editor, UserID: s.alice}))
	assert.Empty(t, listed(Which{GrantID: s.grants["own"].ID}), "a person's own space is never there")
	assert.Empty(t, listed(Which{GrantID: s.grants["beta"].ID}))
	assert.NotEmpty(t, endingRead(ctx, t, b, s.grants["acme"].ID).MadeFrom, "the person's own list has it")

	var paged []string
	cursor := ""
	for range 5 {
		grants, next, err := b.GrantsOfCompany(wordsAdmin(ctx), s.acme, Which{}, cursor, 1)
		require.NoError(t, err)
		for _, g := range grants {
			paged = append(paged, g.Grant.ID)
		}
		if cursor = next; cursor == "" {
			break
		}
	}
	assert.ElementsMatch(t, ids("acme", "app", "builder", "bob acme"), paged)

	_, _, err := b.GrantsOfCompany(ctx, "", Which{}, "", 0)
	require.ErrorIs(t, err, errNoCompany)
}

func TestEndForCompany(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	s := newEndingScene(ctx, t, b, 1)
	admin := wordsAdmin(ctx)

	for name, wrong := range map[string]struct {
		in     context.Context
		which  Which
		reason string
		code   connect.Code
		why    refusal.Reason
	}{
		"two things":         {admin, Which{ClientID: s.app, UserID: s.bob}, "", connect.CodeInvalidArgument, refusal.ProgramWhichMissing},
		"nothing":            {admin, Which{}, "", connect.CodeInvalidArgument, refusal.ProgramWhichMissing},
		"staff say no why":   {wordsStaff(ctx), Which{All: true}, "", connect.CodeInvalidArgument, refusal.ProgramReasonMissing},
		"another company's":  {admin, Which{GrantID: s.grants["beta"].ID}, "", connect.CodeNotFound, refusal.ProgramGrantUnknown},
		"of one's own space": {admin, Which{GrantID: s.grants["own"].ID}, "", connect.CodeNotFound, refusal.ProgramGrantUnknown},
	} {
		count, err := b.EndForCompany(wrong.in, s.acme, wrong.which, wrong.reason)
		require.Error(t, err, name)
		benchRefused(t, err, wrong.code, wrong.why)
		assert.Zero(t, count, name)
	}
	_, err := b.EndForCompany(admin, "", Which{All: true}, "")
	require.ErrorIs(t, err, errNoCompany)
	assert.ElementsMatch(t, s.all(), s.alive(ctx, t, b))

	reason := "That project is over."
	endingTaken(t, b)
	for _, step := range []struct {
		which Which
		count int
		left  []string
	}{
		{Which{GrantID: s.grants["acme"].ID}, 1, []string{"own", "app", "builder", "beta", "bob own", "bob acme"}},
		{Which{ClientID: s.app}, 1, []string{"own", "builder", "beta", "bob own", "bob acme"}},
		{Which{UserID: s.bob}, 1, []string{"own", "builder", "beta", "bob own"}},
		{Which{All: true}, 1, []string{"own", "beta", "bob own"}},
		{Which{All: true}, 0, []string{"own", "beta", "bob own"}},
	} {
		count, err := b.EndForCompany(admin, s.acme, step.which, reason)
		require.NoError(t, err)
		assert.Equal(t, step.count, count)
		assert.ElementsMatch(t, step.left, s.alive(ctx, t, b))
	}
	assert.Equal(t, endedByCompany, endingRead(ctx, t, b, s.grants["acme"].ID).EndedWhy)
	mails := wordsMails(endingTaken(t, b), mailEnded)
	require.Len(t, mails, 4)
	assert.Equal(t, reason, mails[0].About.Fields["reason"])
}

func TestEndForCompanyOfThousands(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	service, _ := b.serves(ctx, t, "notes", "notes:read")
	editor := b.known(ctx, t, "editor", identity.ProgramByAddress)
	acme := b.company(ctx, t, "Acme", nil)
	wordsCrowd(ctx, t, b, acme, editor, service.Resource, 1200)
	endingTaken(t, b)

	count, err := b.EndForCompany(wordsAdmin(ctx), acme, Which{All: true}, "")
	require.NoError(t, err)
	assert.Equal(t, 1200, count)
	assert.Zero(t, wordsLive(ctx, t, b))
	assert.Len(t, wordsMails(endingTaken(t, b), mailEnded), 1200)
}
