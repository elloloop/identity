package family

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/audit"
)

// waiting adds a child of nine who signed up alone and waits for a consent.
func (b *guardBench) waiting(name string) string {
	b.t.Helper()
	return b.account(name, 9, identity.StatusPendingParentalConsent)
}

// entered asks whether somebody may be signed in as they are now.
func (b *guardBench) entered(userID string) error {
	b.t.Helper()
	return b.Enter(b.ctx, b.user(userID), identity.NewSession{UserID: userID})
}

// sound checks that no child's account is on without a consent of a guardian of theirs, and that nobody who waits for one is signed
// in.
func (b *guardBench) sound() {
	b.t.Helper()
	var wrong int
	require.NoError(b.t, b.DB.QueryRow(b.ctx, `
		SELECT count(*) FROM users AS u
		WHERE u.project_id = $1 AND (
			(u.status = 'active' AND u.date_of_birth_present AND u.date_of_birth_ms > $2 AND NOT EXISTS (
				SELECT 1 FROM parental_consents AS c
				JOIN guardian_edges AS g ON g.project_id = c.project_id AND g.guardian_user_id = c.consenting_user_id AND g.child_user_id = c.child_user_id
				WHERE c.project_id = u.project_id AND c.child_user_id = u.id AND c.revoked_at_ms = 0))
			OR (u.status = 'pending_parental_consent' AND EXISTS (
				SELECT 1 FROM sessions AS s
				WHERE s.project_id = u.project_id AND s.user_id = u.id AND s.revoked_at_ms = 0)))`,
		b.project, *guardBorn(13)).Scan(&wrong))
	require.Zero(b.t, wrong, "children who are open without a consent")
}

// consentLines are the two lines of a consent that made somebody a guardian.
func consentLines(c store.ParentalConsent, factors ...any) []guardLine {
	return []guardLine{
		{Event: audit.EventParentalConsentGranted, By: c.ConsentingUserID, Of: c.ChildUserID, Success: true, Details: map[string]any{
			"consent_id": c.ID, "policy_version": c.PolicyVersion, "factors": factors, "stepped_up": c.SteppedUp,
		}},
		{Event: audit.EventGuardianEdgeCreated, By: c.ConsentingUserID, Of: c.ChildUserID, Success: true, Details: map[string]any{"consent_id": c.ID}},
	}
}

// consentOver are the two lines of a consent that was taken back.
func consentOver(c store.ParentalConsent, reason, status string, sessions int, covered bool) []guardLine {
	return []guardLine{
		{Event: audit.EventGuardianEdgeRemoved, By: c.ConsentingUserID, Of: c.ChildUserID, Success: true, Details: map[string]any{"consent_id": c.ID}},
		{Event: audit.EventParentalConsentRevoked, By: c.ConsentingUserID, Of: c.ChildUserID, Success: true, Details: map[string]any{
			"consent_id": c.ID, "reason": reason, "child_status": status, "sessions": float64(sessions), "still_covered": covered,
		}},
	}
}

// consentEnded is a consent as it is once whoever gave it took it back, now.
func consentEnded(c store.ParentalConsent) store.ParentalConsent {
	c.RevokedAtMs, c.RevokedByUserID = guardNow, c.ConsentingUserID
	return c
}

func TestGrant(t *testing.T) {
	t.Parallel()

	t.Run("the child signs in after it, and not before", func(t *testing.T) {
		t.Parallel()
		b := newGuardBench(t)
		pat, robin := b.adult("pat"), b.waiting("robin")
		guardRefused(t, b.entered(robin), connect.CodeFailedPrecondition, refusal.ParentalConsentRequired)

		given, err := b.Grant(b.as(pat), " "+robin+" ", " 2026-01 ", guardRight)
		require.NoError(t, err)
		assert.Equal(t, identity.StatusActive, given.ChildStatus)
		assert.Equal(t, store.ParentalConsent{
			ID: given.Consent.ID, ProjectID: b.project, ChildUserID: robin, ConsentingUserID: pat, PolicyVersion: "2026-01",
			Factors: FactorVerifiedPhone, SteppedUp: true, ConsentIP: "192.0.2.7", ConsentUserAgent: "an app", GrantedAtMs: guardNow,
		}, given.Consent)
		assert.Equal(t, []store.ParentalConsent{given.Consent}, b.kept(robin))
		assert.ElementsMatch(t, consentLines(given.Consent, FactorVerifiedPhone), b.took())
		assert.True(t, b.guards(pat, robin))
		assert.Zero(t, b.live(robin), "it opens no session")
		require.NoError(t, b.entered(robin))

		written := b.logs.FilterMessage("parental_consent_given")
		require.Equal(t, 1, written.Len())
		assert.Equal(t, map[string]any{
			"user_id": robin, "guardian_user_id": pat, "consent_id": given.Consent.ID, "stepped_up": true,
		}, written.All()[0].ContextMap())
	})

	t.Run("two grown-ups, one after the other", func(t *testing.T) {
		t.Parallel()
		b := newGuardBench(t)
		pat, sam, robin := b.adult("pat"), b.adult("sam"), b.waiting("robin")
		given, err := b.Grant(b.as(pat), robin, "2026-01", guardRight)
		require.NoError(t, err)
		b.took()
		second, err := b.Grant(b.as(sam), robin, "2026-01", guardRight)
		guardRefused(t, err, connect.CodeFailedPrecondition, refusal.ConsentNotAwaited)
		assert.Zero(t, second)
		assert.Equal(t, []guardLine{guardNo(grantConsent, sam, robin, "child_status")}, b.took())
		assert.Equal(t, []store.ParentalConsent{given.Consent}, b.kept(robin))
		assert.False(t, b.guards(sam, robin))
	})

	for name, tc := range map[string]struct {
		years  int
		change func(*identity.User)
		phone  bool
		rules  func(*AgeRules)
		given  StepUp
		code   connect.Code
		reason refusal.Reason
		step   string
	}{
		"switched off": {
			years: 40, change: func(u *identity.User) { u.Status = identity.StatusDeactivated }, phone: true, given: guardRight,
			code: connect.CodeFailedPrecondition, reason: refusal.AccountNotActive, step: "guardian_inactive",
		},
		"a teenager": {
			years: 17, phone: true, given: guardRight,
			code: connect.CodePermissionDenied, reason: refusal.GuardianNotAdult, step: "guardian_minor",
		},
		"nobody knows how old, where that is asked for": {
			years: guardUnknown, phone: true, rules: func(r *AgeRules) { r.GuardianKnownAdult = true }, given: guardRight,
			code: connect.CodePermissionDenied, reason: refusal.GuardianNotAdult, step: "adult_profile",
		},
		"a wrong password": {
			years: 40, phone: true, given: StepUp{Password: "a guess"},
			code: connect.CodeUnauthenticated, reason: refusal.GuardianStepUpFailed, step: "step_up",
		},
		"nothing that tells them apart from the child": {
			years: 40, given: guardRight,
			code: connect.CodeFailedPrecondition, reason: refusal.GuardianFactorMissing, step: "verified_factor",
		},
	} {
		t.Run("refused to somebody: "+name, func(t *testing.T) {
			t.Parallel()
			b := newGuardBench(t)
			if tc.rules != nil {
				tc.rules(&b.settings.rules)
			}
			pat, robin := b.account("pat", tc.years, identity.StatusActive, func(u *identity.User) {
				u.PasswordHash = "a hash"
				if tc.change != nil {
					tc.change(u)
				}
			}), b.waiting("robin")
			b.keys.passwords[pat] = guardPassword
			if tc.phone {
				b.name(pat, identity.KindPhone, b.number())
			}
			given, err := b.Grant(b.as(pat), robin, "2026-01", tc.given)
			guardRefused(t, err, tc.code, tc.reason)
			assert.Zero(t, given)
			assert.Equal(t, []guardLine{guardNo(grantConsent, pat, robin, tc.step)}, b.took())
			assert.Empty(t, b.kept(robin))
			assert.False(t, b.guards(pat, robin))
			assert.Equal(t, identity.StatusPendingParentalConsent, b.status(robin))
		})
	}

	t.Run("requests that name nothing", func(t *testing.T) {
		t.Parallel()
		b := newGuardBench(t)
		pat, robin := b.adult("pat"), b.waiting("robin")
		for name, tc := range map[string][2]string{
			"no child":                 {" ", "2026-01"},
			"a child that cannot be":   {strings.Repeat("a", 129), "2026-01"},
			"no policy version":        {robin, " \n"},
			"oneself":                  {pat, "2026-01"},
			"oneself, in more letters": {" " + pat, "2026-01"},
		} {
			_, err := b.Grant(b.as(pat), tc[0], tc[1], guardRight)
			guardRefused(t, err, connect.CodeInvalidArgument, refusal.ChildRequestInvalid)
			assert.Zero(t, b.keys.checked, name)
		}
		assert.Empty(t, b.took())
	})

	t.Run("a child that does not wait", func(t *testing.T) {
		t.Parallel()
		b := newGuardBench(t)
		pat := b.adult("pat")
		for _, childID := range []string{
			"nobody", b.account("alex", 9, identity.StatusActive), b.account("robin", 9, identity.StatusDeactivated),
			b.account("jo", 9, identity.StatusPendingDeletion),
		} {
			_, err := b.Grant(b.as(pat), childID, "2026-01", guardRight)
			assert.Equal(t, errConsentNotAwaited, err, "which of them it is, is not said")
			assert.Equal(t, []guardLine{guardNo(grantConsent, pat, childID, "child_status")}, b.took())
			assert.Empty(t, b.kept(childID))
		}
	})

	t.Run("faults", func(t *testing.T) {
		t.Parallel()
		b := newGuardBench(t)
		pat, robin := b.adult("pat"), b.waiting("robin")
		for name, broken := range map[string]*error{
			"the settings": &b.settings.fails, "the passwords": &b.keys.fails, "the audit list": &b.audits.fails,
			"the listeners": &b.audits.news.fails,
		} {
			*broken = errGuard
			_, err := b.Grant(b.as(pat), robin, "2026-01", guardRight)
			guardFault(t, err)
			require.ErrorIs(t, err, errGuard, name)
			*broken = nil
			assert.Empty(t, b.kept(robin), name)
			assert.False(t, b.guards(pat, robin), name)
			assert.Equal(t, identity.StatusPendingParentalConsent, b.status(robin), name)
		}
		assert.Empty(t, b.took())
	})
}

func TestGrantAtOnce(t *testing.T) {
	t.Parallel()
	b := newGuardBench(t, guardConns)
	pat, sam, robin := b.adult("pat"), b.adult("sam"), b.waiting("robin")
	calls := make([]func() error, 0, 2)
	for _, guardian := range []string{pat, sam} {
		calls = append(calls, func() error {
			_, err := b.Grant(b.as(guardian), robin, "2026-01", guardRight)
			return err
		})
	}
	errs := guardAtOnce(calls...)
	first, second := pat, sam
	if errs[0] != nil {
		first, second = sam, pat
		errs[0], errs[1] = errs[1], errs[0]
	}
	require.NoError(t, errs[0])
	assert.Equal(t, errConsentNotAwaited, errs[1])
	kept := b.kept(robin)
	require.Len(t, kept, 1)
	assert.Equal(t, first, kept[0].ConsentingUserID)
	assert.True(t, b.guards(first, robin))
	assert.False(t, b.guards(second, robin))
	assert.ElementsMatch(t, append(consentLines(kept[0], FactorVerifiedPhone), guardNo(grantConsent, second, robin, "child_status")), b.took())
	b.sound()
}

func TestWriteGrant(t *testing.T) {
	t.Parallel()
	write := func(b *guardBench, guardianID, childID string) (given Consented, err error) {
		err = b.DB.InTx(b.as(guardianID), func(ctx context.Context) (err error) {
			given, err = b.writeGrant(ctx, b.settings.rules, guardianID, childID, "2026-01", []string{FactorPasskey, FactorVerifiedPhone}, false)
			return err
		})
		return given, err
	}

	t.Run("the rows and the lines", func(t *testing.T) {
		t.Parallel()
		b := newGuardBench(t)
		b.settings.rules.Markets, b.settings.rules.DefaultMarket = map[string]Thresholds{"GB": {ChildMaxAge: 12, AdultAge: 18}}, "GB"
		pat, robin := b.adult("pat"), b.waiting("robin")
		given, err := write(b, pat, robin)
		require.NoError(t, err)
		assert.Equal(t, identity.StatusActive, given.ChildStatus)
		assert.Equal(t, []store.ParentalConsent{given.Consent}, b.kept(robin))
		assert.Equal(t, "GB", given.Consent.Market, "the market whose lines decided")
		assert.Equal(t, "passkey,verified_phone", given.Consent.Factors)
		assert.False(t, given.Consent.SteppedUp, "that nothing was proved is kept")
		assert.True(t, b.guards(pat, robin))
		assert.Equal(t, identity.StatusActive, b.status(robin))
		assert.ElementsMatch(t, consentLines(given.Consent, FactorPasskey, FactorVerifiedPhone), b.took())
	})

	t.Run("the child was deleted meanwhile", func(t *testing.T) {
		t.Parallel()
		b := newGuardBench(t)
		pat, robin := b.adult("pat"), b.waiting("robin")
		b.gone(robin)
		_, err := write(b, pat, robin)
		assert.Equal(t, errConsentNotAwaited, err)
		assert.Empty(t, b.kept(robin))
		assert.Empty(t, b.took())
	})

	t.Run("the guardian was closed meanwhile", func(t *testing.T) {
		t.Parallel()
		b := newGuardBench(t)
		pat, robin := b.adult("pat"), b.waiting("robin")
		b.turn(pat, identity.StatusDeactivated)
		_, err := write(b, pat, robin)
		assert.Equal(t, errAccountInactive, err)
		b.gone(pat)
		_, err = write(b, pat, robin)
		assert.Equal(t, errAccountInactive, err)
		assert.Empty(t, b.kept(robin))
		assert.Equal(t, identity.StatusPendingParentalConsent, b.status(robin))
	})

	t.Run("a guardian from before", func(t *testing.T) {
		t.Parallel()
		b := newGuardBench(t)
		pat, robin := b.adult("pat"), b.waiting("robin")
		first, err := write(b, pat, robin)
		require.NoError(t, err)
		_, err = b.Revoke(b.as(pat), robin, "")
		require.NoError(t, err)
		b.took()
		b.clock.Add(guardDay)
		second, err := write(b, pat, robin)
		require.NoError(t, err)
		assert.Equal(t, []store.ParentalConsent{consentEnded(first.Consent), second.Consent}, b.kept(robin))
		assert.True(t, b.guards(pat, robin))
		assert.ElementsMatch(t, consentLines(second.Consent, FactorPasskey, FactorVerifiedPhone), b.took())
	})

	t.Run("somebody who is a guardian already", func(t *testing.T) {
		t.Parallel()
		b := newGuardBench(t)
		pat, robin := b.adult("pat"), b.waiting("robin")
		b.tie(pat, robin)
		given, err := write(b, pat, robin)
		require.NoError(t, err)
		assert.Equal(t, consentLines(given.Consent, FactorPasskey, FactorVerifiedPhone)[:1], b.took(), "no tie was made")
	})
}

func TestMoveHeld(t *testing.T) {
	t.Parallel()
	b := newGuardBench(t)
	robin := b.waiting("robin")
	move := func(u *identity.User, to string) error {
		return b.DB.InTx(b.ctx, func(ctx context.Context) error { return b.moveHeld(ctx, u, to, guardNow) })
	}
	require.NoError(t, move(b.user(robin), identity.StatusActive))
	assert.Equal(t, identity.StatusActive, b.status(robin))
	assert.Equal(t, []string{"user.updated " + robin}, b.audits.news.took())
	for _, off := range []string{identity.StatusPendingParentalConsent, identity.StatusDeactivated} {
		guardFault(t, move(&identity.User{ID: robin, Status: identity.StatusPendingParentalConsent}, off))
		assert.Equal(t, identity.StatusActive, b.status(robin), "it has another status than it was read with")
		assert.Empty(t, b.audits.news.took())
		require.NoError(t, move(b.user(robin), off))
		assert.Equal(t, []string{"user.deactivated " + robin}, b.audits.news.took(), off)
		require.NoError(t, move(b.user(robin), identity.StatusActive))
		b.audits.news.took()
	}
}

func TestRevoke(t *testing.T) {
	t.Parallel()

	t.Run("the only consent", func(t *testing.T) {
		t.Parallel()
		b := newGuardBench(t)
		pat, robin := b.adult("pat"), b.account("robin", 9, identity.StatusActive)
		given := b.consent(pat, robin)
		b.session(robin)
		b.session(robin)
		b.session(pat)
		left, err := b.Revoke(b.as(pat), " "+robin, "we moved")
		require.NoError(t, err)
		assert.Equal(t, Consented{Consent: consentEnded(given), ChildStatus: identity.StatusPendingParentalConsent}, left)
		assert.Equal(t, []store.ParentalConsent{left.Consent}, b.kept(robin), "it stays on record, with its end")
		assert.Equal(t, identity.StatusPendingParentalConsent, b.status(robin))
		assert.Zero(t, b.live(robin))
		assert.Equal(t, 1, b.live(pat), "the guardian's own session stays")
		assert.Equal(t, []guardEnd{{UserID: robin, Why: "account_suspended", By: pat, Sessions: 2}}, b.ends.told)
		assert.False(t, b.guards(pat, robin))
		assert.ElementsMatch(t, consentOver(given, "we moved", "pending_parental_consent", 2, false), b.took())
		assert.Equal(t, []string{"user.deactivated " + robin, "guardian.removed " + pat}, b.audits.news.took(),
			"whoever trusts a token that is out hears of it")
		assert.Empty(t, b.mails.took(), "there is no other guardian to tell")
		guardRefused(t, b.entered(robin), connect.CodeFailedPrecondition, refusal.ParentalConsentRequired)

		written := b.logs.FilterMessage("parental_consent_taken_back")
		require.Equal(t, 1, written.Len())
		assert.Equal(t, map[string]any{
			"user_id": robin, "guardian_user_id": pat, "consent_id": given.ID, "child_status": "pending_parental_consent",
		}, written.All()[0].ContextMap(), "without the reason, which is what somebody typed")

		_, err = b.Revoke(b.as(pat), robin, "again")
		assert.Equal(t, errNoActiveConsent, err)
		assert.Empty(t, b.took())
		assert.Equal(t, []store.ParentalConsent{left.Consent}, b.kept(robin), "the first end stays")
	})

	t.Run("one of two", func(t *testing.T) {
		t.Parallel()
		b := newGuardBench(t)
		pat, sam, robin := b.adult("pat"), b.adult("sam"), b.account("robin", 9, identity.StatusActive)
		pats, sams := b.consent(pat, robin), b.consent(sam, robin)
		b.session(robin)
		left, err := b.Revoke(b.as(pat), robin, "")
		require.NoError(t, err)
		assert.Equal(t, Consented{Consent: consentEnded(pats), ChildStatus: identity.StatusActive}, left)
		assert.ElementsMatch(t, []store.ParentalConsent{consentEnded(pats), sams}, b.kept(robin))
		assert.Equal(t, 1, b.live(robin))
		assert.Empty(t, b.ends.told)
		assert.False(t, b.guards(pat, robin))
		assert.True(t, b.guards(sam, robin))
		assert.ElementsMatch(t, consentOver(pats, "", "active", 0, true), b.took())
		assert.Equal(t, []string{"guardian.removed " + pat}, b.audits.news.took())
		assert.Equal(t, []secondMail{secondNews(sam, "guardian_removed", "pat", "robin")}, b.mails.took())
	})

	t.Run("one of two, and the other's account is gone", func(t *testing.T) {
		t.Parallel()
		b := newGuardBench(t)
		pat, sam, robin := b.adult("pat"), b.adult("sam"), b.account("robin", 9, identity.StatusActive)
		pats, sams := b.consent(pat, robin), b.consent(sam, robin)
		b.session(robin)
		b.gone(sam)
		left, err := b.Revoke(b.as(pat), robin, "")
		require.NoError(t, err)
		assert.Equal(t, Consented{Consent: consentEnded(pats), ChildStatus: identity.StatusPendingParentalConsent}, left,
			"nobody is left who answers for the child")
		assert.ElementsMatch(t, []store.ParentalConsent{consentEnded(pats), sams}, b.kept(robin), "both stay on record")
		assert.Zero(t, b.live(robin))
		assert.ElementsMatch(t, consentOver(pats, "", "pending_parental_consent", 1, false), b.took())
		b.sound()

		jo := b.adult("jo")
		_, err = b.Grant(b.as(jo), robin, "2026-01", guardRight)
		require.NoError(t, err, "somebody else can answer for the child now")
		require.NoError(t, b.entered(robin))
	})

	t.Run("two of the same grown-up", func(t *testing.T) {
		t.Parallel()
		b := newGuardBench(t)
		pat, robin := b.adult("pat"), b.account("robin", 9, identity.StatusActive)
		older := b.consent(pat, robin)
		newer := older
		newer.ID, newer.GrantedAtMs = "pconsent_"+identity.NewID(), older.GrantedAtMs+1
		require.NoError(t, b.Consents.Insert(b.ctx, newer))
		left, err := b.Revoke(b.as(pat), robin, "")
		require.NoError(t, err)
		assert.Equal(t, consentEnded(newer), left.Consent, "the newest is the one that is returned")
		assert.Equal(t, []store.ParentalConsent{consentEnded(older), consentEnded(newer)}, b.kept(robin))
		assert.Equal(t, identity.StatusPendingParentalConsent, left.ChildStatus)
	})

	t.Run("nothing to take back", func(t *testing.T) {
		t.Parallel()
		b := newGuardBench(t)
		pat, sam, robin := b.adult("pat"), b.adult("sam"), b.account("robin", 9, identity.StatusActive)
		pats := b.consent(pat, robin)
		b.tie(sam, robin)
		b.session(robin)
		for _, call := range [][2]string{{sam, robin}, {pat, "nobody"}, {pat, sam}, {robin, robin}} {
			_, err := b.Revoke(b.as(call[0]), call[1], "")
			assert.Equal(t, errNoActiveConsent, err)
		}
		_, err := b.Revoke(b.as(pat), " ", "")
		guardRefused(t, err, connect.CodeInvalidArgument, refusal.ChildRequestInvalid)
		assert.Equal(t, []store.ParentalConsent{pats}, b.kept(robin))
		assert.True(t, b.guards(sam, robin), "a guardian who gave none stays one")
		assert.Equal(t, 1, b.live(robin))
		assert.Equal(t, identity.StatusActive, b.status(robin))
		assert.Empty(t, b.took())
	})

	for name, tc := range map[string]struct {
		years    int
		status   string
		want     string
		sessions int
	}{
		"a child who is switched off stays so":    {9, identity.StatusDeactivated, identity.StatusDeactivated, 1},
		"one who waits already goes on waiting":   {9, identity.StatusPendingParentalConsent, identity.StatusPendingParentalConsent, 1},
		"one whose account is to be deleted":      {9, identity.StatusPendingDeletion, identity.StatusPendingDeletion, 1},
		"a teenager waits":                        {15, identity.StatusActive, identity.StatusPendingParentalConsent, 0},
		"somebody of whom nobody knows how old":   {guardUnknown, identity.StatusActive, identity.StatusPendingParentalConsent, 0},
		"an adult by now keeps the account as is": {18, identity.StatusActive, identity.StatusActive, 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newGuardBench(t)
			pat, robin := b.adult("pat"), b.account("robin", tc.years, tc.status)
			given := b.consent(pat, robin)
			b.session(robin)
			left, err := b.Revoke(b.as(pat), robin, "")
			require.NoError(t, err)
			assert.Equal(t, Consented{Consent: consentEnded(given), ChildStatus: tc.want}, left)
			assert.Equal(t, tc.want, b.status(robin))
			assert.Equal(t, tc.sessions, b.live(robin))
			assert.False(t, b.guards(pat, robin))
			assert.ElementsMatch(t, consentOver(given, "", tc.want, 1-tc.sessions, false), b.took())
		})
	}

	t.Run("faults", func(t *testing.T) {
		t.Parallel()
		b := newGuardBench(t)
		pat, robin := b.adult("pat"), b.account("robin", 9, identity.StatusActive)
		given := b.consent(pat, robin)
		b.session(robin)
		for name, broken := range map[string]*error{
			"the settings": &b.settings.fails, "the sessions": &b.ends.fails, "the audit list": &b.audits.fails,
		} {
			*broken = errGuard
			_, err := b.Revoke(b.as(pat), robin, "")
			guardFault(t, err)
			require.ErrorIs(t, err, errGuard, name)
			*broken = nil
			assert.Equal(t, []store.ParentalConsent{given}, b.kept(robin), name)
			assert.True(t, b.guards(pat, robin), name)
			assert.Equal(t, identity.StatusActive, b.status(robin), name)
			assert.Equal(t, 1, b.live(robin), name)
		}
		assert.Empty(t, b.took())
		assert.Empty(t, b.ends.told)
	})
}

func TestRevokeAtOnce(t *testing.T) {
	t.Parallel()
	revoke := func(b *guardBench, guardianID, childID string) func(context.Context) error {
		return func(ctx context.Context) error {
			_, err := b.Revoke(b.by(ctx, guardianID), childID, "")
			return err
		}
	}

	t.Run("against a consent of another grown-up", func(t *testing.T) {
		t.Parallel()
		b := newGuardBench(t, guardConns)
		pat, sam := b.adult("pat"), b.adult("sam")
		grant := func(childID string) func(context.Context) error {
			return func(ctx context.Context) error {
				_, err := b.Grant(b.by(ctx, sam), childID, "2026-01", guardRight)
				return err
			}
		}
		robin := b.account("robin", 9, identity.StatusActive)
		b.consent(pat, robin)
		b.session(robin)
		first, second := b.inOrder(revoke(b, pat, robin), grant(robin))
		require.NoError(t, first)
		require.NoError(t, second, "the child waits again by the time the other's turn comes")
		assert.Equal(t, identity.StatusActive, b.status(robin))
		assert.Zero(t, b.live(robin))
		assert.False(t, b.guards(pat, robin))
		assert.True(t, b.guards(sam, robin))
		b.sound()

		alex := b.account("alex", 9, identity.StatusActive)
		b.consent(pat, alex)
		first, second = b.inOrder(grant(alex), revoke(b, pat, alex))
		assert.Equal(t, errConsentNotAwaited, first)
		require.NoError(t, second)
		assert.Equal(t, identity.StatusPendingParentalConsent, b.status(alex))
		b.sound()
	})

	t.Run("against an action of the same guardian", func(t *testing.T) {
		t.Parallel()
		b := newGuardBench(t, guardConns)
		pat := b.adult("pat")
		// on switches a child on again, as the guardian's action does.
		on := func(childID string) func(context.Context) error {
			return func(ctx context.Context) error {
				return b.within(b.by(ctx, pat), reactivate, childID, func(ctx context.Context, child *identity.User) (map[string]any, error) {
					return nil, b.moveHeld(ctx, child, identity.StatusActive, guardNow)
				})
			}
		}
		robin := b.account("robin", 9, identity.StatusDeactivated)
		b.consent(pat, robin)
		first, second := b.inOrder(on(robin), revoke(b, pat, robin))
		require.NoError(t, first)
		require.NoError(t, second)
		assert.Equal(t, identity.StatusPendingParentalConsent, b.status(robin))
		b.sound()

		alex := b.account("alex", 9, identity.StatusDeactivated)
		b.consent(pat, alex)
		first, second = b.inOrder(revoke(b, pat, alex), on(alex))
		require.NoError(t, first)
		assert.Equal(t, errNotGuardian, second)
		assert.Equal(t, identity.StatusDeactivated, b.status(alex))
		b.sound()
	})
}

func TestFactors(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		guardian identity.User
		passkey  bool
		want     []string
	}{
		"a phone":           {identity.User{PhoneVerified: true}, false, []string{"verified_phone"}},
		"a passkey":         {identity.User{}, true, []string{"passkey"}},
		"an identity check": {identity.User{IDVVerified: true}, false, []string{"identity_verification"}},
		"all three":         {identity.User{PhoneVerified: true, IDVVerified: true}, true, []string{"identity_verification", "passkey", "verified_phone"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tc.guardian.ID = "pat"
			s := New(Deps{Credentials: &guardCredentials{passkeys: map[string]bool{"pat": tc.passkey, "sam": true}}})
			factors, err := s.factors(t.Context(), &tc.guardian)
			require.NoError(t, err)
			assert.Equal(t, tc.want, factors)
			assert.True(t, slices.IsSorted(factors))
		})
	}

	s := New(Deps{Credentials: &guardCredentials{passkeys: map[string]bool{}}})
	for name, guardian := range map[string]identity.User{
		"nothing": {}, "a proved address": {Email: "pat@acme.example", EmailVerified: true}, "a phone that is not proved": {PhoneNumber: "+15550100"},
	} {
		factors, err := s.factors(t.Context(), &guardian)
		guardRefused(t, err, connect.CodeFailedPrecondition, refusal.GuardianFactorMissing)
		assert.Empty(t, factors, name)
	}

	s = New(Deps{Credentials: &guardCredentials{fails: errGuard}})
	_, err := s.factors(t.Context(), &identity.User{PhoneVerified: true})
	guardFault(t, err)
	assert.ErrorIs(t, err, errGuard)
}

func TestConsentOf(t *testing.T) {
	t.Parallel()
	ctx := identity.WithProject(t.Context(), identity.Project{ID: "acme"})
	called := identity.WithCaller(ctx, identity.Caller{UserID: "pat", Network: "192.0.2.7", UserAgent: "an app"})
	c := consentOf(called, "robin", "pat", "2026-01", "GB", []string{FactorVerifiedPhone, FactorPasskey}, true, guardNow)
	assert.Regexp(t, "^pconsent_.{16,}$", c.ID)
	assert.Equal(t, store.ParentalConsent{
		ID: c.ID, ProjectID: "acme", ChildUserID: "robin", ConsentingUserID: "pat", PolicyVersion: "2026-01", Factors: "passkey,verified_phone",
		SteppedUp: true, ConsentIP: "192.0.2.7", ConsentUserAgent: "an app", GrantedAtMs: guardNow, Market: "GB",
	}, c)
	var empty []string
	for i, v := 0, reflect.ValueOf(c); i < v.NumField(); i++ {
		if v.Field(i).IsZero() {
			empty = append(empty, v.Type().Field(i).Name)
		}
	}
	assert.Equal(t, []string{"RevokedAtMs", "RevokedByUserID"}, empty, "every other column says something")

	again := consentOf(called, "robin", "pat", "2026-01", "GB", nil, false, guardNow)
	assert.NotEqual(t, c.ID, again.ID)
	assert.Empty(t, again.Factors)
	assert.False(t, again.SteppedUp)

	unknown := consentOf(identity.WithCaller(ctx, identity.Caller{UserID: "pat"}), "robin", "pat", "2026-01", "", nil, true, guardNow)
	assert.Empty(t, unknown.ConsentIP)
	assert.Empty(t, unknown.ConsentUserAgent)

	broken := consentOf(identity.WithCaller(ctx, identity.Caller{UserAgent: "an \xff app"}), "robin", "pat", "2026-01", "", nil, true, guardNow)
	assert.Equal(t, "an \uFFFD app", broken.ConsentUserAgent, "the database takes no other text")
}

func TestFactorList(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		factors []string
		want    string
	}{
		"none":               {nil, ""},
		"one":                {[]string{"passkey"}, "passkey"},
		"three in any order": {[]string{"verified_phone", "identity_verification", "passkey"}, "identity_verification,passkey,verified_phone"},
		"one of them twice":  {[]string{"passkey", "verified_phone", "passkey"}, "passkey,verified_phone"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			given := slices.Clone(tc.factors)
			assert.Equal(t, tc.want, factorList(given))
			assert.Equal(t, tc.factors, given, "what was given stays as it is")
			assert.ElementsMatch(t, slices.Compact(slices.Sorted(slices.Values(tc.factors))), Factors(store.ParentalConsent{Factors: tc.want}))
		})
	}
}

func TestFactorsRead(t *testing.T) {
	t.Parallel()
	for kept, want := range map[string][]string{
		"":        nil,
		"passkey": {"passkey"},
		"identity_verification,passkey,verified_phone": {"identity_verification", "passkey", "verified_phone"},
		",passkey, ,verified_phone,":                   {"passkey", "verified_phone"},
		"notary,passkey":                               {"notary", "passkey"},
	} {
		assert.Equal(t, want, Factors(store.ParentalConsent{Factors: kept}), kept)
	}
}
