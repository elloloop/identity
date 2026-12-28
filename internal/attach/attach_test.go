package attach

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

func TestAttachPutsAPhoneOnACompanysAccount(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		proved                    identity.Proven
		kind, value, shown, tells string
	}{
		"a phone":    {attachByPhone(attachPhone), identity.KindPhone, attachPhone, "•••• 0123", "attached_phone"},
		"an address": {attachByMail(attachAddress), identity.KindEmail, attachAddress, "a•••@example.com", "attached_address"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newAttachWorld(t)
			proof := w.proof(ctx, t, attachSID, tc.proved)

			login, err := w.s.Attach(ctx, w.alice, proof)
			require.NoError(t, err)
			assert.NotEmpty(t, login.ID)
			assert.Equal(t, identity.AttachedLogin{
				ID: login.ID, ProjectID: w.project, TenantID: w.acme, UserID: w.alice, Kind: tc.kind, Value: tc.value,
				AddedAtMs: attachNow, LastUsedAtMs: attachNow,
			}, login)
			assert.Equal(t, []identity.AttachedLogin{login}, w.rows(ctx, t))
			assert.True(t, w.used(ctx, t, proof))

			lines := w.events.taken()
			require.Len(t, lines, 1)
			assert.Equal(t, "login_attached", lines[0].EventType)
			assert.Equal(t, w.acme, lines[0].TenantID)
			assert.Equal(t, w.alice, lines[0].Target)
			assert.Equal(t, map[string]string{"attached_login_id": login.ID, "kind": tc.kind, "shown": tc.shown}, attachDetails(t, lines[0]))

			// The message goes to a mailbox of the company's, and says nothing of which phone or address it is.
			assert.Equal(t, []attachTold{{kind: "way_added", about: identity.Told{
				ProjectID: w.project, EventID: login.ID, UserID: w.alice, TenantID: w.acme, Fields: map[string]string{"what": tc.tells},
			}}}, w.teller.taken())
			assert.Empty(t, w.ending.taken(), "nothing ends")
		})
	}
}

func TestAttachIsRefused(t *testing.T) {
	t.Parallel()
	byPhone := attachByPhone(attachPhone)
	for name, tc := range map[string]struct {
		before func(ctx context.Context, t *testing.T, w *attachWorld)
		ways   func(*identity.ProjectWays)
		user   func(w *attachWorld) string
		sid    string
		proved identity.Proven
		used   bool
		code   connect.Code
		reason refusal.Reason
	}{
		"an account a person made": {
			user:   func(w *attachWorld) string { return w.dana },
			proved: byPhone, code: connect.CodeFailedPrecondition, reason: refusal.AttachedToOwnAccount,
		},
		"an account that is not active": {
			before: func(ctx context.Context, t *testing.T, w *attachWorld) {
				t.Helper()
				w.exec(ctx, t, `UPDATE users SET status = 'suspended' WHERE project_id = $1 AND id = $2`, w.alice)
			},
			proved: byPhone, code: connect.CodeFailedPrecondition, reason: refusal.AccountNotActive,
		},
		"an account that is gone": {
			user:   func(w *attachWorld) string { return w.project + "/nobody" },
			proved: byPhone, code: connect.CodeFailedPrecondition, reason: refusal.AccountNotActive,
		},
		"phones are off": {
			before: func(ctx context.Context, t *testing.T, w *attachWorld) {
				t.Helper()
				require.NoError(t, w.allow(ctx, w.acme, false, true))
			},
			proved: byPhone, code: connect.CodeFailedPrecondition, reason: refusal.AttachedKindNotAllowed,
		},
		"addresses are off while phones are on": {
			before: func(ctx context.Context, t *testing.T, w *attachWorld) {
				t.Helper()
				require.NoError(t, w.allow(ctx, w.acme, true, false))
			},
			proved: attachByMail(attachAddress), code: connect.CodeFailedPrecondition, reason: refusal.AttachedKindNotAllowed,
		},
		"an address on a domain this company verified": {
			before: func(ctx context.Context, t *testing.T, w *attachWorld) {
				t.Helper()
				w.verify(ctx, t, w.acme, "acme.example")
			},
			proved: attachByMail("alice@acme.example"), code: connect.CodeFailedPrecondition, reason: refusal.AttachedOnCompanyDomain,
		},
		"an address on a domain another company verified": {
			before: func(ctx context.Context, t *testing.T, w *attachWorld) {
				t.Helper()
				w.verify(ctx, t, w.beta, "beta.example")
			},
			proved: attachByMail("alice@beta.example"), code: connect.CodeFailedPrecondition, reason: refusal.AttachedOnCompanyDomain,
		},
		"an address the project does not take as a person's own": {
			ways:   func(ways *identity.ProjectWays) { ways.OwnAddresses = "public_mail" },
			proved: attachByMail("alice@work.example"), code: connect.CodeFailedPrecondition, reason: refusal.AttachedNotPersonal,
		},
		"an address on a domain the product gives companies names under": {
			ways:   func(ways *identity.ProjectWays) { ways.MailDomains = []string{"mail.example"} },
			proved: attachByMail("alice@mail.example"), code: connect.CodeFailedPrecondition, reason: refusal.AttachedNotPersonal,
		},
		"an address under such a domain that no company has yet": {
			ways:   func(ways *identity.ProjectWays) { ways.MailDomains = []string{"mail.example"} },
			proved: attachByMail("alice@gamma.mail.example"), code: connect.CodeFailedPrecondition, reason: refusal.AttachedNotPersonal,
		},
		"an address a provider vouches for": {
			proved: identity.Proven{Way: identity.WayProvider, Source: "google", Names: []identity.Name{
				{Kind: identity.KindProvider, Source: "google", Value: "1001", Address: attachAddress},
			}},
			code: connect.CodeFailedPrecondition, reason: refusal.AttachedNotByCode,
		},
		"a passkey": {
			proved: identity.Proven{Way: identity.WayPasskey, CredentialID: "passkey"},
			code:   connect.CodeFailedPrecondition, reason: refusal.AttachedNotByCode,
		},
		"a proof of another session": {
			sid: "sid-of-another", proved: byPhone, code: connect.CodeNotFound, reason: refusal.ProofNotFound,
		},
		"a proof another call used": {
			used: true, proved: byPhone, code: connect.CodeNotFound, reason: refusal.ProofNotFound,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newAttachWorld(t)
			if tc.before != nil {
				tc.before(ctx, t, w)
			}
			if tc.ways != nil {
				ctx = attachWays(ctx, tc.ways)
			}
			user, sid := w.alice, attachSID
			if tc.user != nil {
				user = tc.user(w)
			}
			if tc.sid != "" {
				sid = tc.sid
			}
			proof := w.proof(ctx, t, sid, tc.proved)
			if tc.used {
				w.exec(ctx, t, `UPDATE proof_attempts SET used_at_ms = 1 WHERE project_id = $1 AND id = $2`, proof)
			}

			login, err := w.s.Attach(ctx, user, proof)
			refused := attachRefused(t, err, tc.code, tc.reason)
			assert.NotContains(t, refused.Say, attachPhone)
			assert.Equal(t, identity.AttachedLogin{}, login)
			assert.Empty(t, w.rows(ctx, t))
			assert.Empty(t, w.events.taken())
			assert.Empty(t, w.teller.taken())
			assert.Equal(t, tc.used, w.used(ctx, t, proof), "a refusal does not use the proof up")
		})
	}
}

func TestAttachTakesAnAddressAtAPublicProvider(t *testing.T) {
	t.Parallel()
	w, ctx := newAttachWorld(t)
	ctx = attachWays(ctx, func(ways *identity.ProjectWays) { ways.OwnAddresses = "public_mail" })
	_, err := w.s.Attach(ctx, w.alice, w.proof(ctx, t, attachSID, attachByMail(attachAddress)))
	require.NoError(t, err)
	_, err = w.s.Attach(ctx, w.alice, w.proof(ctx, t, attachSID, attachByPhone(attachPhone)))
	require.NoError(t, err, "a phone is a person's own always")
	assert.Len(t, w.rows(ctx, t), 2)
}

func TestAttachNeedsTheCompanysOwnRecentWay(t *testing.T) {
	t.Parallel()
	for name, misses := range map[string]func(w *attachWorld) map[string]identity.Missing{
		"a session an attached phone opened":               func(w *attachWorld) map[string]identity.Missing { return w.sessions.missing },
		"a session that proved the company's way long ago": func(w *attachWorld) map[string]identity.Missing { return w.sessions.old },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newAttachWorld(t)
			proof := w.proof(ctx, t, attachSID, attachByPhone(attachPhone))
			misses(w)[attachSID] = attachOwnWay

			_, err := w.s.Attach(ctx, w.alice, proof)
			refused := attachRefused(t, err, connect.CodeFailedPrecondition, refusal.AttachedNeedsCompanysWay)
			assert.Equal(t, attachOwnWay, refused.Missing)
			assert.Empty(t, w.rows(ctx, t))

			delete(misses(w), attachSID)
			_, err = w.s.Attach(ctx, w.alice, proof)
			require.NoError(t, err, "the same proof serves once the company's way was proved again")
			assert.Len(t, w.rows(ctx, t), 1)
		})
	}
}

func TestAttachAgainWithTheSameProof(t *testing.T) {
	t.Parallel()
	w, ctx := newAttachWorld(t)
	proof := w.proof(ctx, t, attachSID, attachByPhone(attachPhone))
	var logins [2]identity.AttachedLogin
	attach := func(i int) func() error {
		return func() (err error) {
			logins[i], err = w.s.Attach(ctx, w.alice, proof)
			return err
		}
	}
	for _, err := range attachAtOnce(attach(0), attach(1)) {
		require.NoError(t, err)
	}
	assert.Equal(t, logins[0], logins[1], "sent twice at once, both get the one answer")

	w.clock.Add(1000)
	w.sessions.old[attachSID] = attachOwnWay
	again, err := w.s.Attach(ctx, w.alice, proof)
	require.NoError(t, err, "sent again it answers also where nothing new could be attached")
	assert.Equal(t, logins[0], again)
	assert.Equal(t, []identity.AttachedLogin{again}, w.rows(ctx, t))
	assert.Len(t, w.events.taken(), 1)
	assert.Len(t, w.teller.taken(), 1)
	delete(w.sessions.old, attachSID)

	require.NoError(t, w.s.Remove(ctx, w.acme, w.alice, again.ID, w.alice))
	_, err = w.s.Attach(ctx, w.alice, proof)
	attachRefused(t, err, connect.CodeNotFound, refusal.ProofNotFound)
	assert.Empty(t, w.rows(ctx, t), "an old proof does not put back what was taken off")
}

func TestAttachFailsWhole(t *testing.T) {
	t.Parallel()
	for name, breaks := range map[string]func(w *attachWorld){
		"the rule cannot be read":       func(w *attachWorld) { w.rules.err = errAttachBroken },
		"the proof cannot be read":      func(w *attachWorld) { w.proofs.err = errAttachBroken },
		"the line cannot be written":    func(w *attachWorld) { w.events.err = errAttachBroken },
		"the message cannot be written": func(w *attachWorld) { w.teller.err = errAttachBroken },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newAttachWorld(t)
			proof := w.proof(ctx, t, attachSID, attachByPhone(attachPhone))
			breaks(w)
			_, err := w.s.Attach(ctx, w.alice, proof)
			require.ErrorIs(t, err, errAttachBroken)
			assert.NotContains(t, err.Error(), attachPhone)
			assert.Empty(t, w.rows(ctx, t))
			assert.False(t, w.used(ctx, t, proof))
			assert.Empty(t, w.events.taken())
			assert.Empty(t, w.teller.taken())
		})
	}
}

func TestAgain(t *testing.T) {
	t.Parallel()
	w, ctx := newAttachWorld(t)
	account := &store.AttachedAccount{ID: w.alice, TenantID: w.acme, Status: identity.StatusActive}
	used := func(sid string, proved identity.Proven) string {
		t.Helper()
		id := w.proof(ctx, t, sid, proved)
		w.exec(ctx, t, `UPDATE proof_attempts SET used_at_ms = 1 WHERE project_id = $1 AND id = $2`, id)
		return id
	}
	mine := w.login(ctx, t, w.alice, identity.KindPhone, attachPhone, attachNow)
	w.login(ctx, t, w.bob, identity.KindPhone, "+15550124", attachNow)
	w.login(ctx, t, w.alice, identity.KindPhone, "+15550126", attachNow-attachDays*dayMs)
	just := w.login(ctx, t, w.alice, identity.KindPhone, "+15550127", attachNow-attachDays*dayMs+1)
	atProvider := identity.Proven{Way: identity.WayProvider, Names: []identity.Name{{Kind: identity.KindProvider, Source: "google", Value: "1001"}}}

	for name, tc := range map[string]struct {
		proof string
		want  *identity.AttachedLogin
	}{
		"used, and the login is there":           {used(attachSID, attachByPhone(attachPhone)), &mine},
		"not used yet":                           {w.proof(ctx, t, attachSID, attachByPhone(attachPhone)), nil},
		"used, and the login was taken off":      {used(attachSID, attachByPhone("+15550125")), nil},
		"used, and another account has it now":   {used(attachSID, attachByPhone("+15550124")), nil},
		"used, and unused for too long since":    {used(attachSID, attachByPhone("+15550126")), nil},
		"used, and just within the days":         {used(attachSID, attachByPhone("+15550127")), &just},
		"used by another session":                {used("sid-of-another", attachByPhone(attachPhone)), nil},
		"used for something that is not by code": {used(attachSID, atProvider), nil},
		"none of that id":                        {"nothing", nil},
	} {
		got, err := w.s.again(ctx, account, tc.proof)
		require.NoError(t, err, name)
		assert.Equal(t, tc.want, got, name)
	}

	w.proofs.err = errAttachBroken
	_, err := w.s.again(ctx, account, "any")
	require.ErrorIs(t, err, errAttachBroken)
}

func TestPut(t *testing.T) {
	t.Parallel()
	const (
		edge = attachNow - attachDays*dayMs
		live = edge + 1
	)
	name := attachByPhone(attachPhone).Names[0]
	// put runs it as Attach does, in a transaction with the account of Alice.
	put := func(ctx context.Context, w *attachWorld) (login identity.AttachedLogin, added bool, err error) {
		err = w.db.InTx(ctx, func(ctx context.Context) (err error) {
			account := &store.AttachedAccount{ID: w.alice, TenantID: w.acme, Status: identity.StatusActive}
			login, added, err = w.s.put(ctx, account, name)
			return err
		})
		return login, added, err
	}

	t.Run("nobody has it", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAttachWorld(t)
		login, added, err := put(ctx, w)
		require.NoError(t, err)
		assert.True(t, added)
		assert.Equal(t, identity.AttachedLogin{
			ID: login.ID, ProjectID: w.project, TenantID: w.acme, UserID: w.alice, Kind: identity.KindPhone, Value: attachPhone,
			AddedAtMs: attachNow, LastUsedAtMs: attachNow,
		}, login)
		assert.Equal(t, []identity.AttachedLogin{login}, w.rows(ctx, t))
	})

	t.Run("the account has it", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAttachWorld(t)
		had := w.login(ctx, t, w.alice, identity.KindPhone, attachPhone, live)
		login, added, err := put(ctx, w)
		require.NoError(t, err)
		assert.False(t, added)
		had.LastUsedAtMs = attachNow
		assert.Equal(t, had, login, "it stays, and counts as used now")
		assert.Equal(t, []identity.AttachedLogin{had}, w.rows(ctx, t))
	})

	t.Run("another account of the company has it", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAttachWorld(t)
		theirs := w.login(ctx, t, w.bob, identity.KindPhone, attachPhone, live)
		_, _, err := put(ctx, w)
		refused := attachRefused(t, err, connect.CodeAlreadyExists, refusal.AttachedElsewhere)
		assert.Equal(t, *identity.Refuse(refused.Code, refused.Reason, refused.Say), refused, "it names no account")
		assert.NotContains(t, refused.Say, w.bob)
		assert.Equal(t, []identity.AttachedLogin{theirs}, w.rows(ctx, t))
	})

	t.Run("another account has not used it for long", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAttachWorld(t)
		quiet := w.login(ctx, t, w.bob, identity.KindPhone, attachPhone, edge)
		w.session(ctx, t, "by-the-phone", w.bob, quiet.ID)
		login, added, err := put(ctx, w)
		require.NoError(t, err)
		assert.True(t, added)
		assert.Equal(t, []identity.AttachedLogin{login}, w.rows(ctx, t))
		assert.Equal(t, w.alice, login.UserID)

		assert.Equal(t, "attached_removed", w.endOf(ctx, t, "by-the-phone"))
		assert.Equal(t, []attachEnded{{
			ids: []string{quiet.ID}, end: identity.End{Why: "attached_removed", By: "system"},
		}}, w.ending.taken())
		lines := w.events.taken()
		require.Len(t, lines, 1, "the line for the new one is not written here")
		assert.Equal(t, "attached_removed", lines[0].EventType)
		assert.Equal(t, w.bob, lines[0].Target)
		assert.Equal(t, "unused", attachDetails(t, lines[0])["why"])
		assert.Empty(t, w.teller.taken(), "nobody is told of what went by the clock")
	})

	t.Run("the account has not used it for long", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAttachWorld(t)
		quiet := w.login(ctx, t, w.alice, identity.KindPhone, attachPhone, edge)
		login, added, err := put(ctx, w)
		require.NoError(t, err)
		assert.True(t, added)
		assert.NotEqual(t, quiet.ID, login.ID, "what it had opened is over, so it is a new one")
		assert.Equal(t, []identity.AttachedLogin{login}, w.rows(ctx, t))
	})

	t.Run("others have it where that is no matter", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAttachWorld(t)
		theirs := w.login(ctx, t, w.carol, identity.KindPhone, attachPhone, live)
		w.exec(ctx, t, `INSERT INTO identifiers (id, project_id, user_id, kind, value, state, added_at_ms, proved_at_ms)
			VALUES ($2, $1, $3, 'phone', $4, 'active', 1, 1)`, identity.NewID(), w.dana, attachPhone)
		login, added, err := put(ctx, w)
		require.NoError(t, err, "at another company, and as the way of somebody's own account")
		assert.True(t, added)
		assert.ElementsMatch(t, []identity.AttachedLogin{theirs, login}, w.rows(ctx, t))
	})

	t.Run("what it had opened cannot be ended", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAttachWorld(t)
		quiet := w.login(ctx, t, w.bob, identity.KindPhone, attachPhone, edge)
		w.ending.err = errAttachBroken
		_, _, err := put(ctx, w)
		require.ErrorIs(t, err, errAttachBroken)
		assert.Equal(t, []identity.AttachedLogin{quiet}, w.rows(ctx, t))
	})
}

func TestPutKeepsToTheLimits(t *testing.T) {
	t.Parallel()
	const live, quiet = attachNow, attachNow - attachDays*dayMs
	w, ctx := newAttachWorld(t)
	ctx = attachWays(ctx, func(ways *identity.ProjectWays) { ways.MaxPhones, ways.MaxEmails = 2, 1 })
	put := func(proved identity.Proven) error {
		account := &store.AttachedAccount{ID: w.alice, TenantID: w.acme, Status: identity.StatusActive}
		return w.db.InTx(ctx, func(ctx context.Context) error {
			_, _, err := w.s.put(ctx, account, proved.Names[0])
			return err
		})
	}
	w.login(ctx, t, w.alice, identity.KindPhone, "+15550101", live)
	w.login(ctx, t, w.alice, identity.KindPhone, "+15550102", quiet)
	w.login(ctx, t, w.bob, identity.KindPhone, "+15550103", live)

	require.NoError(t, put(attachByPhone("+15550104")), "one below the most, as a quiet one does not count")
	attachRefused(t, put(attachByPhone("+15550105")), connect.CodeFailedPrecondition, refusal.AttachedTooMany)
	require.NoError(t, put(attachByPhone("+15550104")), "one it has already is no more")
	require.NoError(t, put(attachByMail(attachAddress)), "addresses are counted apart")
	attachRefused(t, put(attachByMail("a.lice@example.com")), connect.CodeFailedPrecondition, refusal.AttachedTooMany)
}

func TestProvedByCode(t *testing.T) {
	t.Parallel()
	phone, mail := attachByPhone(attachPhone), attachByMail(attachAddress)
	for name, tc := range map[string]struct {
		proved identity.Proven
		want   identity.Name
	}{
		"a phone by code":    {phone, phone.Names[0]},
		"an address by code": {mail, mail.Names[0]},
		"an address by a provider": {proved: identity.Proven{Way: identity.WayProvider, Source: "google", Names: []identity.Name{
			{Kind: identity.KindProvider, Source: "google", Value: "1001", Address: attachAddress},
		}}},
		"an address a provider proved": {proved: identity.Proven{Way: identity.WayProvider, Source: "google", Names: mail.Names}},
		"a company's sign-in":          {proved: identity.Proven{Way: identity.WayCompany, Names: mail.Names}},
		"a password":                   {proved: identity.Proven{Way: identity.WayPassword, UserID: "alice", Names: mail.Names}},
		"a passkey":                    {proved: identity.Proven{Way: identity.WayPasskey, CredentialID: "passkey"}},
		"a phone's way with an address": {
			proved: identity.Proven{Way: identity.WayPhoneCode, Names: mail.Names},
		},
		"no name":   {proved: identity.Proven{Way: identity.WayPhoneCode}},
		"two names": {proved: identity.Proven{Way: identity.WayPhoneCode, Names: append(attachByPhone("+15550124").Names, phone.Names...)}},
	} {
		got, err := provedByCode(tc.proved)
		assert.Equal(t, tc.want, got, name)
		if tc.want == (identity.Name{}) {
			attachRefused(t, err, connect.CodeFailedPrecondition, refusal.AttachedNotByCode)
		} else {
			assert.NoError(t, err, name)
		}
	}
}

func TestMayAttach(t *testing.T) {
	t.Parallel()
	phones, addresses := identity.TenantRule{AttachedPhonesAllowed: true}, identity.TenantRule{AttachedAddressesAllowed: true}
	both := identity.TenantRule{AttachedPhonesAllowed: true, AttachedAddressesAllowed: true}
	for name, tc := range map[string]struct {
		rule                 identity.TenantRule
		kind                 string
		controlled, personal bool
		want                 refusal.Reason
	}{
		"a phone, both on":                        {both, identity.KindPhone, false, true, ""},
		"a phone, only phones on":                 {phones, identity.KindPhone, false, true, ""},
		"a phone, only addresses on":              {addresses, identity.KindPhone, false, true, refusal.AttachedKindNotAllowed},
		"a phone, both off":                       {identity.TenantRule{}, identity.KindPhone, false, true, refusal.AttachedKindNotAllowed},
		"an address, both on":                     {both, identity.KindEmail, false, true, ""},
		"an address, only addresses on":           {addresses, identity.KindEmail, false, true, ""},
		"an address, only phones on":              {phones, identity.KindEmail, false, true, refusal.AttachedKindNotAllowed},
		"an address on a company's domain":        {both, identity.KindEmail, true, true, refusal.AttachedOnCompanyDomain},
		"an address that is not a person's own":   {both, identity.KindEmail, false, false, refusal.AttachedNotPersonal},
		"off, and on a company's domain":          {phones, identity.KindEmail, true, false, refusal.AttachedKindNotAllowed},
		"a username, which is never attached":     {both, identity.KindUsername, false, true, refusal.AttachedKindNotAllowed},
		"on a company's domain, and not personal": {both, identity.KindEmail, true, false, refusal.AttachedOnCompanyDomain},
	} {
		err := mayAttach(tc.rule, tc.kind, tc.controlled, tc.personal)
		if tc.want == "" {
			assert.NoError(t, err, name)
			continue
		}
		attachRefused(t, err, connect.CodeFailedPrecondition, tc.want)
	}
}
