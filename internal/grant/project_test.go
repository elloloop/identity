package grant

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// wordsStaff is ctx for a call of the project's staff.
func wordsStaff(ctx context.Context) context.Context {
	return identity.WithCaller(ctx, identity.Caller{UserID: "staff-1", Staff: true})
}

// wordsAdmin is ctx for a call of an admin of a company.
func wordsAdmin(ctx context.Context) context.Context {
	return identity.WithCaller(ctx, identity.Caller{UserID: "admin-1"})
}

// wordsLive is how many grants of the project are live.
func wordsLive(ctx context.Context, t *testing.T, b *bench) int {
	t.Helper()
	count, err := strconv.Atoi(b.text(ctx, t,
		`SELECT count(*)::text FROM program_grants WHERE project_id = $1 AND ended_at_ms = 0`, identity.ProjectOf(ctx).ID))
	require.NoError(t, err)
	return count
}

// wordsNothingLive fails the test if a program still has a live grant, or a yes that waits to be traded.
func wordsNothingLive(ctx context.Context, t *testing.T, b *bench, clientID string) {
	t.Helper()
	projectID := identity.ProjectOf(ctx).ID
	require.Equal(t, "0", b.text(ctx, t,
		`SELECT count(*)::text FROM program_grants WHERE project_id = $1 AND client_id = $2 AND ended_at_ms = 0`,
		projectID, clientID), "a grant of it is live")
	require.Equal(t, "0", b.text(ctx, t, `
		SELECT count(*)::text FROM program_requests
		WHERE project_id = $1 AND client_id = $2 AND answer = 'yes' AND traded_at_ms = 0 AND expires_at_ms > $3`,
		projectID, clientID, b.now()), "a yes to it can still be traded")
}

// wordsCrowd gives a program a grant of each of number accounts that it makes, all in one company. It is called once for
// a bench.
func wordsCrowd(ctx context.Context, t *testing.T, b *bench, tenantID, clientID, resource string, number int) {
	t.Helper()
	storetest.Accounts(ctx, t, b.db, number)
	b.exec(ctx, t, `
		INSERT INTO program_grants (id, project_id, user_id, tenant_id, client_id, resource, scopes, proofs, made_at_ms)
		SELECT 'crowd-' || $1 || n, $1, $2 || n, $3, $4, $5, '{notes:read}', '[]', $6
		FROM generate_series(1, $7::int) AS n`,
		identity.ProjectOf(ctx).ID, strings.TrimSuffix(storetest.AccountID(ctx, 0), "0"), tenantID, clientID, resource,
		b.now(), number)
}

// wordsMails are the mails of one kind among what was told.
func wordsMails(told endingTold, kind string) []benchMail {
	var mails []benchMail
	for _, mail := range told.mails {
		if mail.Kind == kind {
			mails = append(mails, mail)
		}
	}
	return mails
}

// wordsLines is how many lines of one type the audit list got.
func wordsLines(told endingTold, eventType string) int {
	count := 0
	for _, line := range told.lines {
		if line.EventType == eventType {
			count++
		}
	}
	return count
}

func TestIn(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	own := identity.ProjectOf(ctx).ID
	for _, named := range []string{"", own} {
		got, err := b.in(ctx, named)
		require.NoError(t, err)
		assert.Equal(t, own, identity.ProjectOf(got).ID, "%q", named)
	}
	other := identity.ProjectOf(storetest.Project(t, b.db)).ID
	got, err := b.in(ctx, other)
	require.NoError(t, err)
	assert.Equal(t, other, identity.ProjectOf(got).ID)

	_, err = b.in(ctx, "project-of-nobody")
	require.Error(t, err)
}

func TestAfterID(t *testing.T) {
	t.Parallel()
	for cursor, want := range map[string]string{"": "", writeCursor(0, "a-program"): "a-program"} {
		got, err := afterID(cursor)
		require.NoError(t, err)
		assert.Equal(t, want, got)
	}
	for _, cursor := range []string{writeCursor(7, "a-program"), "??"} {
		_, err := afterID(cursor)
		benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramCursorInvalid)
	}
}

func TestOfProject(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	b.serves(ctx, t, "notes", "notes:read")
	editor := b.known(ctx, t, "editor", identity.ProgramByAddress)
	board := b.known(ctx, t, "board", identity.ProgramByApp)
	script := b.known(ctx, t, "script", identity.ProgramByRegistration)
	unmet := "https://unmet.example.com/program.json"
	standingSays(ctx, t, b, "", unmet, identity.ProgramRefused)
	all := slices.Sorted(slices.Values([]string{editor, board, script, unmet}))

	found := func(ctx context.Context, projectID, search string) []string {
		programs, next, err := b.OfProject(ctx, projectID, search, "", 0)
		require.NoError(t, err)
		require.Empty(t, next)
		ids := []string{}
		for _, p := range programs {
			ids = append(ids, p.Program.ClientID)
		}
		return ids
	}
	assert.Equal(t, all, found(ctx, "", ""))
	assert.Equal(t, []string{board}, found(ctx, "", "BOAR"), "by name")
	assert.Equal(t, []string{editor}, found(ctx, "", "Editor.Example"), "by host")
	assert.Equal(t, []string{script}, found(ctx, "", strings.ToUpper(script)), "by client id")
	assert.Empty(t, found(ctx, "", "%"), "a percent sign is itself")

	var paged []string
	cursor := ""
	for range len(all) + 1 {
		programs, next, err := b.OfProject(ctx, "", "", cursor, 1)
		require.NoError(t, err)
		require.Len(t, programs, 1)
		paged = append(paged, programs[0].Program.ClientID)
		if cursor = next; cursor == "" {
			break
		}
	}
	assert.Equal(t, all, paged)

	_, _, err := b.OfProject(ctx, "", "", "??", 0)
	benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramCursorInvalid)
	assert.Empty(t, found(ctx, identity.ProjectOf(storetest.Project(t, b.db)).ID, ""), "another project's")
}

func TestProjectPrograms(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	s := newEndingScene(ctx, t, b, 1)
	script := b.known(ctx, t, "script", identity.ProgramByRegistration)
	gone := "https://gone.example.com/program.json"
	standingSays(ctx, t, b, "", gone, identity.ProgramRefused)
	word := identity.ProgramWord{
		ProjectID: identity.ProjectOf(ctx).ID, ClientID: s.editor, Word: identity.ProgramVouched,
		Name: "Painter's helper", Note: "we made it", SetBy: "staff-1", SetAtMs: b.now(),
	}
	written, err := b.d.Words.Put(ctx, word, 0)
	require.NoError(t, err)
	require.True(t, written)
	b.exec(ctx, t, `UPDATE programs SET last_used_at_ms = $2 WHERE client_id = $1`, s.editor, benchAt+5)

	seen, err := b.projectPrograms(ctx, []string{s.editor, script, gone})
	require.NoError(t, err)
	require.Len(t, seen, 3)

	editor := seen[0]
	assert.Equal(t, ShownProgram{
		ClientID: s.editor, Name: "Painter's helper", KnownBy: identity.ProgramByAddress, Host: "editor1.example.com", Vouched: true,
	}, editor.Program)
	require.NotNil(t, editor.Said)
	assert.Equal(t, identity.ProgramVouched, editor.Said.Word)
	assert.Equal(t, "we made it", editor.Said.Note)
	assert.Equal(t, int64(1), editor.Said.Revision)
	assert.Equal(t, 2, editor.People)
	assert.Equal(t, 2, editor.Tenants)
	assert.Equal(t, benchAt, editor.FirstSeenAtMs)
	assert.Equal(t, benchAt+5, editor.LastUsedAtMs)
	assert.Equal(t, "editor1", editor.CallsItself)

	assert.Equal(t, script, seen[1].Program.ClientID)
	assert.Zero(t, seen[1].People)
	assert.Nil(t, seen[1].Said)
	assert.Empty(t, seen[1].CallsItself)

	assert.Equal(t, ShownProgram{ClientID: gone, Name: gone}, seen[2].Program)
	require.NotNil(t, seen[2].Said)
	assert.Equal(t, identity.ProgramRefused, seen[2].Said.Word)
}

func TestSetForProject(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	s := newEndingScene(ctx, t, b, 1)
	script := b.known(ctx, t, "script", identity.ProgramByRegistration)
	project := identity.ProjectOf(ctx)
	project.Look.LogoHosts = []string{"marks.example.com"}
	staff := wordsStaff(identity.WithProject(ctx, project))
	mark := "https://marks.example.com/editor.png"

	seen, err := b.SetForProject(staff, "", SaidByProject{ClientID: s.editor, Word: identity.ProgramVouched})
	require.NoError(t, err)
	assert.True(t, seen.Program.Vouched)
	assert.Equal(t, "editor1", seen.Program.Name)
	assert.Empty(t, seen.CallsItself)
	require.NotNil(t, seen.Said)
	assert.Equal(t, int64(1), seen.Said.Revision)
	assert.Equal(t, "staff-1", seen.Said.SetBy)

	named := SaidByProject{ClientID: s.editor, Word: identity.ProgramVouched, Name: "Painter's helper", LogoURL: mark}
	_, err = b.SetForProject(staff, "", named)
	benchRefused(t, err, connect.CodeAborted, refusal.ProgramWordStale)
	named.ExpectedRevision = 1
	seen, err = b.SetForProject(staff, "", named)
	require.NoError(t, err)
	assert.Equal(t, "Painter's helper", seen.Program.Name)
	assert.Equal(t, mark, seen.Program.LogoURL)
	assert.Equal(t, "editor1", seen.CallsItself)

	endingTaken(t, b)
	_, err = b.SetForProject(staff, "", named)
	require.NoError(t, err, "what stands already is said again")
	assert.Zero(t, wordsLines(endingTaken(t, b), auditDecided), "and is written down once")

	seen, err = b.SetForProject(staff, "", SaidByProject{ClientID: s.editor, ExpectedRevision: 2})
	require.NoError(t, err)
	assert.Nil(t, seen.Said)
	assert.False(t, seen.Program.Vouched)
	assert.ElementsMatch(t, s.all(), s.alive(ctx, t, b), "none of this ended anything")

	for name, wrong := range map[string]struct {
		said   SaidByProject
		code   connect.Code
		reason refusal.Reason
	}{
		"a mark on another host":        {SaidByProject{ClientID: s.editor, Word: identity.ProgramVouched, LogoURL: "https://other.example.com/a.png"}, connect.CodeInvalidArgument, refusal.ProgramMarkInvalid},
		"a mark that is not https":      {SaidByProject{ClientID: s.editor, Word: identity.ProgramVouched, LogoURL: "http://marks.example.com/a.png"}, connect.CodeInvalidArgument, refusal.ProgramMarkInvalid},
		"a refusal without a reason":    {SaidByProject{ClientID: s.editor, Word: identity.ProgramRefused}, connect.CodeInvalidArgument, refusal.ProgramReasonMissing},
		"a word of companies":           {SaidByProject{ClientID: s.editor, Word: identity.ProgramAllowed}, connect.CodeInvalidArgument, refusal.ProgramWordInvalid},
		"a name with a refusal":         {SaidByProject{ClientID: s.editor, Word: identity.ProgramRefused, Reason: "no", Name: "x"}, connect.CodeInvalidArgument, refusal.ProgramWordInvalid},
		"a name of two lines":           {SaidByProject{ClientID: s.editor, Word: identity.ProgramVouched, Name: "a\nb"}, connect.CodeInvalidArgument, refusal.ProgramWordInvalid},
		"a reason nobody can see":       {SaidByProject{ClientID: s.editor, Word: identity.ProgramRefused, Reason: "a\x00b"}, connect.CodeInvalidArgument, refusal.ProgramNoteInvalid},
		"a program there is none of":    {SaidByProject{ClientID: "https://none.example.net/p.json", Word: identity.ProgramRefused, Reason: "no"}, connect.CodeUnavailable, refusal.ProgramSilent},
		"an id there is none of":        {SaidByProject{ClientID: "reg_none", Word: identity.ProgramRefused, Reason: "no"}, connect.CodeNotFound, refusal.ProgramUnknown},
		"no id":                         {SaidByProject{Word: identity.ProgramRefused, Reason: "no"}, connect.CodeNotFound, refusal.ProgramUnknown},
		"vouching for a registered one": {SaidByProject{ClientID: script, Word: identity.ProgramVouched}, connect.CodeFailedPrecondition, refusal.ProgramWordNotByName},
	} {
		_, err := b.SetForProject(staff, "", wrong.said)
		require.Error(t, err, name)
		benchRefused(t, err, wrong.code, wrong.reason)
	}

	seen, err = b.SetForProject(staff, "", SaidByProject{ClientID: script, Word: identity.ProgramRefused, Reason: "no"})
	require.NoError(t, err)
	assert.Equal(t, identity.ProgramRefused, seen.Said.Word, "one that registered itself can be refused")

	endingTaken(t, b)
	reason := "It sends what it reads elsewhere."
	seen, err = b.SetForProject(staff, "", SaidByProject{ClientID: s.editor, Word: identity.ProgramRefused, Reason: reason})
	require.NoError(t, err)
	assert.Zero(t, seen.People)
	assert.Equal(t, []string{"app"}, s.alive(ctx, t, b), "two companies and the own spaces")
	ended := endingRead(ctx, t, b, s.grants["own"].ID)
	assert.Equal(t, endedProgramRefused, ended.EndedWhy)
	assert.Equal(t, "staff-1", ended.EndedBy)
	mails := wordsMails(endingTaken(t, b), mailEnded)
	require.Len(t, mails, 2, "one for each of the two people")
	for _, mail := range mails {
		assert.Equal(t, reason, mail.About.Fields["reason"])
	}
}

func TestSetForProjectRaces(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	service, _ := b.serves(ctx, t, "notes", "notes:read")
	alice := b.person(ctx, t, "alice")
	in := b.signedIn(ctx, t, alice, "")
	refuses := func(clientID string) error {
		_, err := b.SetForProject(wordsStaff(ctx), "", SaidByProject{ClientID: clientID, Word: identity.ProgramRefused, Reason: "no"})
		return err
	}
	for i := range 8 {
		traded := b.known(ctx, t, "traded"+strconv.Itoa(i), identity.ProgramByAddress)
		asked, code := endingAnswered(in, t, b, traded, service.Resource)

		answered := b.known(ctx, t, "answered"+strconv.Itoa(i), identity.ProgramByAddress)
		open := b.begins(ctx, t, answered, service.Resource, "notes:read")
		shown, err := b.Look(in, open.RequestID, "")
		require.NoError(t, err)

		for clientID, yes := range map[string]func() error{
			traded: func() error {
				_, err := endingTrades(ctx, b, asked, code)
				return err
			},
			answered: func() error {
				_, err := b.Answer(in, Answer{
					RequestID: open.RequestID, ExpectedRevision: shown.Revision, Yes: true, Scopes: []string{"notes:read"},
				})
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

func TestSpokenOf(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	editor := b.known(ctx, t, "editor", identity.ProgramByAddress)

	_, err := b.spokenOf(ctx, "", false)
	benchRefused(t, err, connect.CodeNotFound, refusal.ProgramUnknown)
	p, err := b.spokenOf(ctx, "reg_none", true)
	require.NoError(t, err)
	assert.Nil(t, p)

	b.clock.Add(2 * benchGood)
	p, err = b.spokenOf(ctx, editor, false)
	require.NoError(t, err)
	require.NotNil(t, p)
	assert.Zero(t, b.hosts.asked.Load(), "refusing one that is known needs no answer from its host")
	_, err = b.spokenOf(ctx, editor, true)
	require.NoError(t, err)
	assert.Positive(t, b.hosts.asked.Load(), "one that is let in is read where that is due")

	off := b.ways(ctx, func(ways *identity.ProjectWays) { ways.Programs.On = false })
	p, err = b.spokenOf(off, "https://unmet.example.com/program.json", true)
	require.NoError(t, err)
	assert.Nil(t, p, "nothing is called while programs are off")
}

func TestSameWord(t *testing.T) {
	t.Parallel()
	stands := identity.ProgramWord{
		Word: identity.ProgramAllowed, Note: "n", Reach: []byte(`[{"resource":"https://notes.example.com","scopes":["a"]}]`),
		SetBy: "one", Revision: 3,
	}
	again := stands
	again.SetBy, again.Revision = "another", 0
	same, err := sameWord(again, stands)
	require.NoError(t, err)
	assert.True(t, same)
	for name, change := range map[string]func(w *identity.ProgramWord){
		"word":  func(w *identity.ProgramWord) { w.Word = identity.ProgramRefused },
		"note":  func(w *identity.ProgramWord) { w.Note = "" },
		"name":  func(w *identity.ProgramWord) { w.Name = "x" },
		"mark":  func(w *identity.ProgramWord) { w.LogoURL = "x" },
		"reach": func(w *identity.ProgramWord) { w.Reach = nil },
	} {
		other := stands
		change(&other)
		same, err := sameWord(other, stands)
		require.NoError(t, err)
		assert.False(t, same, name)
	}
	same, err = sameWord(identity.ProgramWord{Note: "gone"}, identity.ProgramWord{})
	require.NoError(t, err)
	assert.True(t, same, "there is nothing to take back")
}

func TestLockProgram(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	b.serves(ctx, t, "notes", "notes:read")
	for name, clientID := range map[string]string{
		"a program": b.known(ctx, t, "editor", identity.ProgramByAddress),
		"an app":    b.known(ctx, t, "board", identity.ProgramByApp),
	} {
		var mu sync.Mutex
		var order []string
		notes := func(what string) {
			mu.Lock()
			defer mu.Unlock()
			order = append(order, what)
		}
		refused := make(chan error, 1)
		require.NoError(t, b.db.InTx(ctx, func(inside context.Context) error {
			if _, err := b.holdProgram(inside, clientID); err != nil {
				return err
			}
			go func() {
				refused <- b.db.InTx(ctx, func(ctx context.Context) error {
					if err := b.lockProgram(ctx, clientID); err != nil {
						return err
					}
					notes("the refusal")
					return nil
				})
			}()
			knownWaits(ctx, t, b, "SELECT")
			notes("the yes")
			return nil
		}), name)
		require.NoError(t, <-refused, name)
		assert.Equal(t, []string{"the yes", "the refusal"}, order, name)
	}
	require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
		for _, none := range []string{"", "reg_none", "no-such-app"} {
			if err := b.lockProgram(ctx, none); err != nil {
				return err
			}
		}
		return nil
	}))
}

func TestThingsNamed(t *testing.T) {
	t.Parallel()
	assert.Equal(t, 0, thingsNamed(Which{}))
	assert.Equal(t, 1, thingsNamed(Which{All: true}))
	assert.Equal(t, 4, thingsNamed(Which{GrantID: "g", ClientID: "c", UserID: "u", All: true}))
}

func TestEndForProject(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	s := newEndingScene(ctx, t, b, 1)
	staff := wordsStaff(ctx)
	other := identity.ProjectOf(storetest.Project(t, b.db)).ID

	for name, wrong := range map[string]struct {
		projectID string
		which     Which
		reason    string
		code      connect.Code
		why       refusal.Reason
	}{
		"everything":              {"", Which{All: true}, "r", connect.CodeInvalidArgument, refusal.ProgramWhichMissing},
		"two things":              {"", Which{ClientID: s.app, UserID: s.bob}, "r", connect.CodeInvalidArgument, refusal.ProgramWhichMissing},
		"nothing":                 {"", Which{}, "r", connect.CodeInvalidArgument, refusal.ProgramWhichMissing},
		"no reason":               {"", Which{ClientID: s.app}, "", connect.CodeInvalidArgument, refusal.ProgramReasonMissing},
		"another project's grant": {other, Which{GrantID: s.grants["own"].ID}, "r", connect.CodeNotFound, refusal.ProgramGrantUnknown},
	} {
		count, err := b.EndForProject(staff, wrong.projectID, wrong.which, wrong.reason)
		require.Error(t, err, name)
		benchRefused(t, err, wrong.code, wrong.why)
		assert.Zero(t, count, name)
	}
	assert.ElementsMatch(t, s.all(), s.alive(ctx, t, b))

	for _, step := range []struct {
		which Which
		count int
		left  []string
	}{
		{Which{GrantID: s.grants["own"].ID}, 1, []string{"acme", "app", "builder", "beta", "bob own", "bob acme"}},
		{Which{ClientID: s.app}, 1, []string{"acme", "builder", "beta", "bob own", "bob acme"}},
		{Which{UserID: s.bob}, 2, []string{"acme", "builder", "beta"}},
	} {
		count, err := b.EndForProject(staff, "", step.which, "r")
		require.NoError(t, err)
		assert.Equal(t, step.count, count)
		assert.ElementsMatch(t, step.left, s.alive(ctx, t, b))
	}
	assert.Equal(t, endedByProject, endingRead(ctx, t, b, s.grants["own"].ID).EndedWhy)
}

func TestEndForProjectOfThousands(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	service, _ := b.serves(ctx, t, "notes", "notes:read")
	editor := b.known(ctx, t, "editor", identity.ProgramByAddress)
	acme := b.company(ctx, t, "Acme", nil)
	wordsCrowd(ctx, t, b, acme, editor, service.Resource, 1200)
	endingTaken(t, b)

	count, err := b.EndForProject(wordsStaff(ctx), "", Which{ClientID: editor}, "It was retired.")
	require.NoError(t, err)
	assert.Equal(t, 1200, count)
	assert.Zero(t, wordsLive(ctx, t, b))
	mails := wordsMails(endingTaken(t, b), mailEnded)
	require.Len(t, mails, 1200)
	assert.Equal(t, "It was retired.", mails[0].About.Fields["reason"])
}

func TestLotsOf(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	service, _ := b.serves(ctx, t, "notes", "notes:read")
	editor := b.known(ctx, t, "editor", identity.ProgramByAddress)
	acme := b.company(ctx, t, "Acme", nil)
	wordsCrowd(ctx, t, b, acme, editor, service.Resource, 3)
	b.exec(ctx, t, `
		INSERT INTO program_grants (id, project_id, user_id, tenant_id, client_id, resource, scopes, proofs, made_at_ms)
		SELECT 'many-' || n, $1, $2, $3, $4, $5, '{notes:read}', '[]', $6 FROM generate_series(1, $7::int) AS n`,
		identity.ProjectOf(ctx).ID, storetest.AccountID(ctx, 1), acme, editor, service.Resource, benchAt-1, mostInALot)

	lots, err := b.lotsOf(ctx, store.ProgramGrantsOf{ClientID: editor})
	require.NoError(t, err)
	sizes := []int{}
	total := 0
	for _, lot := range lots {
		sizes = append(sizes, len(lot))
		total += len(lot)
	}
	assert.Equal(t, mostInALot+3, total)
	assert.Contains(t, sizes, mostInALot+1, "what one person gave a program is in one lot, however much: %v", sizes)

	none, err := b.lotsOf(ctx, store.ProgramGrantsOf{ClientID: "reg_none"})
	require.NoError(t, err)
	assert.Empty(t, none)
}

func TestGoodReason(t *testing.T) {
	t.Parallel()
	for _, good := range []string{"", "No.", "two\nlines", strings.Repeat("a", mostNoteRunes)} {
		require.NoError(t, goodReason(good))
	}
	for _, wrong := range []string{" x", "a\x00b", strings.Repeat("a", mostNoteRunes+1)} {
		benchRefused(t, goodReason(wrong), connect.CodeInvalidArgument, refusal.ProgramNoteInvalid)
	}
}

func TestWriteWord(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	s := newEndingScene(ctx, t, b, 1)
	row := identity.ProgramWord{
		ProjectID: identity.ProjectOf(ctx).ID, TenantID: s.acme, ClientID: s.editor, Word: identity.ProgramRefused,
		SetBy: "admin-1", SetAtMs: b.now(),
	}
	write := func(row, was identity.ProgramWord, read int64) (rest [][]string, err error) {
		err = b.db.InTx(ctx, func(ctx context.Context) error {
			rest, err = b.writeWord(ctx, row, was, read, ShownProgram{ClientID: row.ClientID, Name: "editor"})
			return err
		})
		return rest, err
	}
	endingTaken(t, b)
	_, err := write(row, identity.ProgramWord{}, 4)
	benchRefused(t, err, connect.CodeAborted, refusal.ProgramWordStale)
	assert.ElementsMatch(t, s.all(), s.alive(ctx, t, b))

	rest, err := write(row, identity.ProgramWord{}, 0)
	require.NoError(t, err)
	assert.Empty(t, rest)
	assert.ElementsMatch(t, []string{"own", "app", "beta", "bob own"}, s.alive(ctx, t, b))
	assert.Equal(t, 1, wordsLines(endingTaken(t, b), auditDecided))
}

func TestEndNamed(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	s := newEndingScene(ctx, t, b, 1)
	end := identity.End{Why: endedByProject, By: "staff-1"}
	for _, of := range []store.ProgramGrantsOf{{ID: "a\x00b"}, {UserID: "a\x00b"}, {ClientID: "a\x00b"}, {ID: "none"}} {
		count, err := b.endNamed(ctx, of, end, "")
		benchRefused(t, err, connect.CodeNotFound, refusal.ProgramGrantUnknown)
		assert.Zero(t, count)
	}
	count, err := b.endNamed(ctx, store.ProgramGrantsOf{ID: s.grants["app"].ID}, end, "")
	require.NoError(t, err)
	assert.Equal(t, 1, count)
	count, err = b.endNamed(ctx, store.ProgramGrantsOf{UserID: s.bob}, end, "")
	require.NoError(t, err)
	assert.Equal(t, 2, count)
	assert.ElementsMatch(t, []string{"own", "acme", "builder", "beta"}, s.alive(ctx, t, b))
}

func TestEndFirstAndEndRest(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	service, _ := b.serves(ctx, t, "notes", "notes:read")
	editor := b.known(ctx, t, "editor", identity.ProgramByAddress)
	acme := b.company(ctx, t, "Acme", nil)
	wordsCrowd(ctx, t, b, acme, editor, service.Resource, mostInALot+2)
	end := identity.End{Why: endedByProject, By: "staff-1"}

	var ended int
	var rest [][]string
	require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) (err error) {
		ended, rest, err = b.endFirst(ctx, store.ProgramGrantsOf{ClientID: editor}, end, "")
		return err
	}))
	assert.Equal(t, mostInALot, ended)
	require.Len(t, rest, 1)
	assert.Equal(t, 2, wordsLive(ctx, t, b))

	ended, err := b.endRest(ctx, rest, end, "")
	require.NoError(t, err)
	assert.Equal(t, 2, ended)
	assert.Zero(t, wordsLive(ctx, t, b))

	require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
		ended, rest, err := b.endFirst(ctx, store.ProgramGrantsOf{ClientID: editor}, end, "")
		assert.Zero(t, ended)
		assert.Empty(t, rest)
		return err
	}))
}

func TestWordRefusals(t *testing.T) {
	t.Parallel()
	for reason, refused := range map[refusal.Reason]struct {
		err  error
		code connect.Code
	}{
		refusal.ProgramReasonMissing: {reasonMissing(), connect.CodeInvalidArgument},
		refusal.ProgramWhichMissing:  {whichMissing("name one"), connect.CodeInvalidArgument},
		refusal.ProgramWordInvalid:   {wordRefused("no such word"), connect.CodeInvalidArgument},
		refusal.ProgramWordStale:     {wordStale(), connect.CodeAborted},
		refusal.ProgramUnknown:       {noProgram(), connect.CodeNotFound},
		refusal.ProgramWordNotByName: {notByName(), connect.CodeFailedPrecondition},
		refusal.ProgramGrantUnknown:  {grantUnknown(), connect.CodeNotFound},
	} {
		benchRefused(t, refused.err, refused.code, reason)
	}
}
