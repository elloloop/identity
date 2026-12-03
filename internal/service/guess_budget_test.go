package service

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
)

const (
	wrongGuess         = "999999"
	testGuessBudget    = 5
	testCodeAttempts   = 3
	guessBudgetAddress = "target@test.com"
	guessTestProject   = "project-a"
)

func budgetRefusals(w *recordingAuditWriter) int {
	return w.countByEventTypeAndDetail(string(audit.EventLoginFailure), "reason", codeGuessBudgetExhausted)
}

// The budget is per address, not per code: asking for a new code, which gives a
// new set of per-code guesses, does not give a new budget. Once the address has
// taken its wrong guesses, even the right code is refused until the window
// ends, and the refusal is audited once.
func TestCodeGuessBudget_ResendingAnEmailedCodeDoesNotResetIt(t *testing.T) {
	svc, repo, rec := passwordlessSvc(t)
	svc.cfg.CodeGuessBudget = testGuessBudget
	svc.cfg.PasswordlessCodeMaxAttempts = testCodeAttempts
	svc.cfg.EmailSendCooldownSeconds = 0
	svc.emailThrottle = newKeyCooldown(0)
	w := newRecordingAuditWriter()
	svc.audit = audit.NewLogger(w, "test-tenant", nil)
	now := time.Now()
	svc.nowFunc = func() time.Time { return now }
	ctx := context.Background()

	sendCode := func() string {
		now = now.Add(time.Minute)
		require.NoError(t, svc.RequestEmailLoginCode(ctx, guessBudgetAddress))
		sent := rec.Sent()
		return extractCodeFromEmail(t, sent[len(sent)-1].Text)
	}
	guess := func(code string) error {
		_, err := svc.VerifyEmailLoginCode(ctx, guessBudgetAddress, code, "", "")
		return err
	}

	// Three wrong guesses spend the first code, two more the second's.
	sendCode()
	for range testCodeAttempts {
		require.ErrorIs(t, guess(wrongGuess), ErrEmailLoginCodeInvalid)
	}
	sendCode()
	for range testGuessBudget - testCodeAttempts {
		require.ErrorIs(t, guess(wrongGuess), ErrEmailLoginCodeInvalid)
	}
	assert.Zero(t, budgetRefusals(w), "the budget is not yet exceeded")

	// A third code has its own full set of per-code guesses, and the right one
	// among them: the address is refused all the same.
	third := sendCode()
	for range 4 {
		require.ErrorIs(t, guess(third), ErrEmailLoginCodeInvalid, "the right code, refused: the address's budget is spent")
	}
	assert.Equal(t, 1, budgetRefusals(w), "audited once for the window, not once per attempt")
	user, _ := repo.FindUserByEmail(ctx, guessBudgetAddress)
	assert.Nil(t, user, "nothing was signed in or created")

	now = now.Add(config.CodeGuessWindow)
	fresh := sendCode()
	require.NoError(t, guess(fresh), "the address is open again when the window has ended")
}

// A guess that is not a wrong one at a code spends nothing: a right guess, and
// a guess when no code is pending, so an address nobody is guessing at keeps
// its budget.
func TestCodeGuessBudget_OnlyWrongGuessesAtACodeSpendIt(t *testing.T) {
	svc, _, rec := passwordlessSvc(t)
	svc.cfg.CodeGuessBudget = testGuessBudget
	svc.emailThrottle = newKeyCooldown(0)
	svc.cfg.EmailSendCooldownSeconds = 0
	ctx := context.Background()

	for range 3 * testGuessBudget {
		_, err := svc.VerifyEmailLoginCode(ctx, guessBudgetAddress, wrongGuess, "", "")
		require.ErrorIs(t, err, ErrEmailLoginCodeInvalid)
	}
	for range 2 * testGuessBudget {
		require.NoError(t, svc.RequestEmailLoginCode(ctx, guessBudgetAddress))
		code := extractCodeFromEmail(t, rec.Sent()[len(rec.Sent())-1].Text)
		_, err := svc.VerifyEmailLoginCode(ctx, guessBudgetAddress, code, "", "")
		require.NoError(t, err, "right guesses give their guess back")
	}
}

// Projects share nothing: wrong guesses in one project spend none of another's
// budget for the same address, so whoever owns a project cannot use up the
// budget of an address in a project that is not theirs; and inside one project,
// a resend still keeps the count.
func TestCodeGuessBudget_IsEachProjectsOwn(t *testing.T) {
	svc, _, rec := passwordlessSvc(t)
	svc.emailThrottle = newKeyCooldown(0)
	svc.cfg.EmailSendCooldownSeconds = 0
	now := time.Now()
	svc.nowFunc = func() time.Time { return now }
	scope := func(id string) context.Context {
		return policyProject(id, func(s *ProjectScope) {
			s.Lifetimes = ProjectLifetimesConfig{CodeGuessBudget: testGuessBudget, EmailCodeMaxAttempts: 10}
		})
	}
	attacker, bystander := scope("attacker"), scope("bystander")
	guess := func(ctx context.Context, code string) error {
		_, err := svc.VerifyEmailLoginCode(ctx, guessBudgetAddress, code, "", "")
		return err
	}
	send := func(ctx context.Context) string {
		now = now.Add(time.Minute)
		require.NoError(t, svc.RequestEmailLoginCode(ctx, guessBudgetAddress))
		sent := rec.Sent()
		return extractCodeFromEmail(t, sent[len(sent)-1].Text)
	}

	// The attacker's project spends the address's whole budget there.
	send(attacker)
	for range testGuessBudget {
		require.ErrorIs(t, guess(attacker, wrongGuess), ErrEmailLoginCodeInvalid)
	}
	require.ErrorIs(t, guess(attacker, send(attacker)), ErrEmailLoginCodeInvalid, "spent in its own project, and a resend keeps it spent")

	// Nothing of that touches the bystander's project, in which the same
	// address has the whole budget.
	code := send(bystander)
	for range testGuessBudget - 1 {
		require.ErrorIs(t, guess(bystander, wrongGuess), ErrEmailLoginCodeInvalid)
	}
	require.NoError(t, guess(bystander, code), "the address can still sign in to the other project")
}

// A guess handed back leaves nothing in the tracker: an address nobody has
// guessed wrong at takes no slot, so probing many addresses cannot push a
// spent budget out, and the entries that remain are the spent ones.
func TestGuessBudget_ARefundThatEmptiesTheCountForgetsTheAddress(t *testing.T) {
	b := newGuessBudget(3, 0, time.Hour)
	const limit = 1
	_, _ = b.reserve(guessTestProject, "spent-1", limit, 0)
	_, _ = b.reserve(guessTestProject, "spent-2", limit, 1)

	for i := range 50 {
		key := fmt.Sprint("probe-", i)
		admitted, _ := b.reserve(guessTestProject, key, limit, int64(10+i))
		require.True(t, admitted)
		b.refund(guessTestProject, key, int64(10+i))
		_, _, held := b.spent.existing(guessTestProject).peek(key)
		assert.False(t, held, "a refund to zero leaves no entry")
	}
	for _, key := range []string{"spent-1", "spent-2"} {
		admitted, _ := b.reserve(guessTestProject, key, limit, 100)
		assert.False(t, admitted, "%s is still spent after every probe", key)
	}
	assert.Equal(t, 2, b.spent.existing(guessTestProject).len(), "only the spent addresses are held")

	b.refund(guessTestProject, "never-reserved", 101)
	assert.Equal(t, 2, b.spent.existing(guessTestProject).len(), "refunding what was never reserved adds nothing")
	b.refund("unknown-project", "spent-1", 102)
	assert.Nil(t, b.spent.existing("unknown-project"), "and a refund makes no store")
}

// A project that fills its own store pushes out none of another's spent
// budgets: each project has a store of its own.
func TestGuessBudget_OneProjectFillingItsStoreLeavesAnothersSpentBudgetInPlace(t *testing.T) {
	const limit = 1
	b := newGuessBudget(3, 0, time.Hour)
	_, _ = b.reserve("victim", "address", limit, 0)
	for i := range 1000 {
		admitted, _ := b.reserve("noisy", fmt.Sprint("address-", i), limit, int64(1+i))
		require.True(t, admitted)
	}
	assert.Equal(t, 3, b.spent.existing("noisy").len(), "the noisy project holds only its own share")
	admitted, _ := b.reserve("victim", "address", limit, 2000)
	assert.False(t, admitted, "the victim's spent budget is where it was")
}

// The number of projects tracked is bounded too: when it is full, the least
// recently active project's store goes, and a project in use is kept.
func TestGuessBudget_TheLeastActiveProjectsStoreMakesRoom(t *testing.T) {
	const limit = 1
	b := newGuessBudget(0, 2, time.Hour)
	_, _ = b.reserve("quiet", "address", limit, 0)
	_, _ = b.reserve("busy", "address", limit, 1)
	admitted, _ := b.reserve("busy", "address", limit, 2)
	require.False(t, admitted, "the busy project is refused, which counts as activity")

	_, _ = b.reserve("newcomer", "address", limit, 3)
	assert.Len(t, b.spent.stores, 2, "the tracker holds a bounded number of projects")
	admitted, _ = b.reserve("busy", "address", limit, 4)
	assert.False(t, admitted, "the active project's budget is kept")
	admitted, _ = b.reserve("quiet", "address", limit, 5)
	assert.True(t, admitted, "the least active project's store was dropped")
}

// An operator's bound holds the budget like any policy value: a project that
// asks for more than the bound allows, and one that asks for nothing, get no
// more than it.
func TestCodeGuessBudget_IsHeldToTheOperatorsBounds(t *testing.T) {
	const bound = 8
	host := policyHost()
	host.CodeGuessBudget = bound
	cfg := withHostBounds(t, host, `{"`+config.PolicyCodeGuessBudget+`":{"max":8}}`)

	greedy := resolveAuthPolicy(cfg, &ProjectScope{ProjectID: "acme", Lifetimes: ProjectLifetimesConfig{CodeGuessBudget: 50}})
	assert.EqualValues(t, bound, greedy.CodeGuessBudget(), "a stored value above the bound is held to it")
	unset := resolveAuthPolicy(cfg, &ProjectScope{ProjectID: "acme"})
	assert.EqualValues(t, bound, unset.CodeGuessBudget(), "so is the compiled default of a project that sets none")

	_, err := ParseProjectConfig(`{"lifetimes":{"code_guess_budget":50}}`)
	require.NoError(t, err, "the compiled range alone allows it")
	require.ErrorContains(t, validateProjectConfigJSON(cfg, `{"lifetimes":{"code_guess_budget":50}}`), config.PolicyCodeGuessBudget,
		"a write above the operator's bound is refused")
	require.ErrorContains(t, validateProjectConfigJSON(nil, `{"lifetimes":{"code_guess_budget":1}}`), config.PolicyCodeGuessBudget,
		"and one below what no project may hold")
}

// The same budget holds a phone number, whichever codes were sent to it.
func TestCodeGuessBudget_ResendingAPhoneCodeDoesNotResetIt(t *testing.T) {
	const number = "+14155550123"
	repo := newFakeRepo()
	sender := &fakeSMSSender{}
	svc := newTestPhoneService(t, repo, sender)
	svc.cfg.CodeGuessBudget = testGuessBudget
	svc.cfg.PhoneCodeMaxAttempts = testCodeAttempts
	svc.cfg.PhoneCodeCooldownSeconds = 0
	svc.phoneThrottle = newKeyCooldown(0)
	now := time.Now()
	svc.nowFunc = func() time.Time { return now }
	w := newRecordingAuditWriter()
	svc.audit = audit.NewLogger(w, "test", nil)
	uid := seedPhoneUser(t, repo, "budget-phone@example.com")
	ctx := context.Background()

	sendCode := func() string {
		now = now.Add(time.Minute)
		require.NoError(t, svc.RequestPhoneVerification(ctx, uid, SessionSignIn{}, number))
		msg, ok := sender.last()
		require.True(t, ok)
		return extractCode(t, msg.Body)
	}
	guess := func(code string) error {
		_, err := svc.VerifyPhoneCode(ctx, uid, SessionSignIn{}, number, code)
		return err
	}

	sendCode()
	for range testCodeAttempts {
		require.ErrorIs(t, guess(wrongGuess), ErrPhoneCodeInvalid)
	}
	sendCode()
	for range testGuessBudget - testCodeAttempts {
		require.ErrorIs(t, guess(wrongGuess), ErrPhoneCodeInvalid)
	}
	third := sendCode()
	require.ErrorIs(t, guess(third), ErrPhoneCodeInvalid, "the right code, refused: the number's budget is spent")
	assert.Equal(t, 1, budgetRefusals(w))

	now = now.Add(config.CodeGuessWindow)
	require.NoError(t, guess(sendCode()))
}

// The tracker itself: a fixed window opened by the first wrong guess, the
// limit holds inside it, a refund returns a guess, and a full tracker keeps the
// addresses that are inside a window.
func TestGuessBudget_Window(t *testing.T) {
	b := newGuessBudget(0, 0, time.Hour)
	const limit = 3
	for i := range limit {
		admitted, _ := b.reserve(guessTestProject, "a", limit, int64(i))
		require.True(t, admitted)
	}
	admitted, announce := b.reserve(guessTestProject, "a", limit, 10)
	assert.False(t, admitted)
	assert.True(t, announce, "the first refusal of a window is announced")
	admitted, announce = b.reserve(guessTestProject, "a", limit, 11)
	assert.False(t, admitted)
	assert.False(t, announce, "and the rest are not")

	b.refund(guessTestProject, "a", 12)
	admitted, _ = b.reserve(guessTestProject, "a", limit, 13)
	assert.True(t, admitted, "a refunded guess can be taken again")

	hour := time.Hour.Milliseconds()
	admitted, _ = b.reserve(guessTestProject, "a", limit, hour-1)
	assert.False(t, admitted, "the window does not slide with later guesses")
	admitted, _ = b.reserve(guessTestProject, "a", limit, hour)
	assert.True(t, admitted, "it ends an hour after the first wrong guess")

	admitted, _ = b.reserve(guessTestProject, "a", 0, 0)
	assert.True(t, admitted, "no limit, no budget")
	var none *guessBudget
	admitted, _ = none.reserve(guessTestProject, "a", limit, 0)
	assert.True(t, admitted)
}

func TestGuessBudget_AFullTrackerKeepsAddressesInsideTheirWindow(t *testing.T) {
	b := newGuessBudget(2, 0, time.Hour)
	const limit = 1
	_, _ = b.reserve(guessTestProject, "spent-1", limit, 0)
	_, _ = b.reserve(guessTestProject, "spent-2", limit, 1)
	_, _ = b.reserve(guessTestProject, "newcomer", limit, 2)

	// The least recently used address was forgotten to make room; the others,
	// still inside their window, are held.
	admitted, _ := b.reserve(guessTestProject, "spent-2", limit, 3)
	assert.False(t, admitted)
	admitted, _ = b.reserve(guessTestProject, "newcomer", limit, 4)
	assert.False(t, admitted)
	admitted, _ = b.reserve(guessTestProject, "spent-1", limit, 5)
	assert.True(t, admitted)
	assert.LessOrEqual(t, b.spent.existing(guessTestProject).len(), 2)
}

// The wrong-guess budget of an address holds a recovery email too: a new code
// gives the address no new guesses.
func TestCodeGuessBudget_ResendingARecoveryEmailCodeDoesNotResetIt(t *testing.T) {
	const spare = "spare@example.net"
	f := newRecoveryEmailFixture(t, ProjectRecoveryEmailsConfig{Enabled: true})
	f.svc.cfg.CodeGuessBudget = testGuessBudget
	f.svc.cfg.PasswordlessCodeMaxAttempts = testCodeAttempts
	w := newRecordingAuditWriter()
	f.svc.audit = audit.NewLogger(w, "project-a", nil)
	user := seedVerified(f.repo, "owner@example.com", "")

	request := func() string {
		f.now = f.now.Add(2 * time.Minute)
		require.NoError(t, f.svc.RequestRecoveryEmail(f.ctx, user.ID, f.signedInNow(), spare))
		return f.codeMailedTo(t, spare)
	}
	verify := func(code string) error {
		_, err := f.svc.VerifyRecoveryEmail(f.ctx, user.ID, f.signedInNow(), spare, code)
		return err
	}

	request()
	for range testCodeAttempts {
		require.ErrorIs(t, verify(wrongGuess), ErrRecoveryEmailCodeInvalid)
	}
	request()
	for range testGuessBudget - testCodeAttempts {
		require.ErrorIs(t, verify(wrongGuess), ErrRecoveryEmailCodeInvalid)
	}
	require.ErrorIs(t, verify(request()), ErrRecoveryEmailCodeInvalid, "the right code from a new mail, with the address's budget spent")
	assert.Equal(t, 1, budgetRefusals(w))
	held, _, _ := f.svc.ListRecoveryEmails(f.ctx, user.ID)
	assert.Empty(t, held)

	f.now = f.now.Add(config.CodeGuessWindow)
	require.NoError(t, verify(request()), "once the window has ended")
}
