package apppassword

import (
	"context"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zapcore"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// mailWrong is a password nobody has, which does not look like an app password.
const mailWrong = "ten green bottles standing"

func TestCheck(t *testing.T) {
	t.Parallel()

	t.Run("for its address, however it is typed", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		alice := w.alice(ctx, t)
		w.domain(ctx, t, alice.TenantID, "acme-mail.example", "acme.example")
		made, secret := w.makes(ctx, t, alice.ID, alice.AddressID)
		want := Found{UserID: alice.ID, AppPasswordID: made.ID, TenantID: alice.TenantID}

		for name, typed := range map[string][2]string{
			"plain":                         {"alice@acme.example", secret},
			"in groups with spaces":         {"alice@acme.example", secret[:4] + " " + secret[4:8] + " " + secret[8:]},
			"in groups with hyphens":        {"alice@acme.example", secret[:16] + "-" + secret[16:]},
			"in capitals":                   {"alice@acme.example", strings.ToUpper(secret)},
			"other capitals of the address": {" Alice@ACME.example", secret},
			"an alias of the domain":        {"alice@acme-mail.example", secret},
		} {
			assert.Equal(t, want, w.signsIn(ctx, t, typed[0], typed[1]), name)
		}
		assert.Empty(t, w.reasons())
	})

	t.Run("for the issued address", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		alice := w.person(ctx, t, "alice")
		w.issued(ctx, t, alice, "alice@accounts.example.com")
		made, secret := w.makes(ctx, t, alice, "")
		assert.Equal(t, Found{UserID: alice, AppPasswordID: made.ID}, w.signsIn(ctx, t, "alice@accounts.example.com", secret))
	})

	t.Run("no company for an address on nobody's domain", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		alice := w.alice(ctx, t)
		made, secret := w.makes(ctx, t, alice.ID, w.address(ctx, t, alice.ID, "alice@example.com"))
		assert.Equal(t, Found{UserID: alice.ID, AppPasswordID: made.ID}, w.signsIn(ctx, t, "alice@example.com", secret))
	})

	t.Run("an address the project keeps only a digest of", func(t *testing.T) {
		t.Parallel()
		for _, key := range []string{"2", "1"} {
			w, ctx := newMailWorld(t)
			w.names.digests = true
			alice := w.person(ctx, t, "alice")
			address := w.address(ctx, t, alice, "alice@example.com", func(i *identity.Identifier) {
				i.Value, i.Address, i.ValueKeyVersion = mailDigest(i.Value, key), "", int32(key[0]-'0')
			})
			made, secret := w.makes(ctx, t, alice, address)
			assert.Equal(t, Found{UserID: alice, AppPasswordID: made.ID}, w.signsIn(ctx, t, "alice@example.com", secret), "key "+key)
		}
	})
}

func TestCheckRefuses(t *testing.T) {
	t.Parallel()

	// Each has Alice with an app password for their address at Acme and the mail service, and changes one thing.
	for name, tc := range map[string]struct {
		change  func(ctx context.Context, t *testing.T, w *mailWorld, alice mailHuman, made store.AppPasswordFor)
		address string
		other   bool // another password than the one that was made
		reason  refusal.Reason
	}{
		"an address nobody has":     {address: "nobody@acme.example", reason: refusal.MailSignInNobody},
		"what is no address":        {address: "alice", reason: refusal.MailSignInNobody},
		"another password":          {other: true, reason: refusal.MailSignInWrong},
		"another address of theirs": {address: "alice@example.com", reason: refusal.MailSignInOtherAddress},
		"one that ended": {
			change: func(ctx context.Context, t *testing.T, w *mailWorld, alice mailHuman, made store.AppPasswordFor) {
				t.Helper()
				require.NoError(t, w.Revoke(mailBy(ctx, alice.ID), made.ID))
			},
			reason: refusal.MailSignInEnded,
		},
		"one for another service": {
			change: func(ctx context.Context, t *testing.T, w *mailWorld, _ mailHuman, made store.AppPasswordFor) {
				t.Helper()
				w.does(ctx, t, `UPDATE app_passwords SET resource = $3 WHERE project_id = $1 AND id = $2`,
					identity.ProjectOf(ctx).ID, made.ID, otherResource)
			},
			reason: refusal.MailSignInOtherService,
		},
		"an account that waits to be deleted": {
			change: func(ctx context.Context, t *testing.T, w *mailWorld, alice mailHuman, _ store.AppPasswordFor) {
				t.Helper()
				w.status(ctx, t, alice.ID, identity.StatusPendingDeletion)
			},
			reason: refusal.MailSignInAccountClosed,
		},
		"another password for a locked account": {
			change: func(ctx context.Context, t *testing.T, w *mailWorld, alice mailHuman, _ store.AppPasswordFor) {
				t.Helper()
				w.locks(ctx, t, alice.ID, mailNow+1)
			},
			other: true, reason: refusal.MailSignInLocked,
		},
		"a company that allows none": {
			change: func(ctx context.Context, t *testing.T, w *mailWorld, alice mailHuman, _ store.AppPasswordFor) {
				t.Helper()
				w.allow(ctx, t, alice.TenantID, false)
			},
			reason: refusal.MailSignInTenantForbids,
		},
		"a suspended company": {
			change: func(ctx context.Context, t *testing.T, w *mailWorld, alice mailHuman, _ store.AppPasswordFor) {
				t.Helper()
				w.suspend(ctx, t, alice.TenantID)
			},
			reason: refusal.MailSignInNoPlace,
		},
		"a suspended place": {
			change: func(ctx context.Context, t *testing.T, w *mailWorld, alice mailHuman, _ store.AppPasswordFor) {
				t.Helper()
				w.place(ctx, t, alice.TenantID, alice.ID, alice.AddressID, identity.PlaceSuspended)
			},
			reason: refusal.MailSignInNoPlace,
		},
		"a place that is over": {
			change: func(ctx context.Context, t *testing.T, w *mailWorld, alice mailHuman, _ store.AppPasswordFor) {
				t.Helper()
				w.placeEnds(ctx, t, alice.TenantID, alice.ID, mailNow)
			},
			reason: refusal.MailSignInNoPlace,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newMailWorld(t)
			alice := w.alice(ctx, t)
			w.address(ctx, t, alice.ID, "alice@example.com")
			made, secret := w.makes(ctx, t, alice.ID, alice.AddressID)
			if tc.change != nil {
				tc.change(ctx, t, w, alice, made)
			}
			address := "alice@acme.example"
			if tc.address != "" {
				address = tc.address
			}
			if tc.other {
				secret, _ = newSecret()
			}
			assert.Empty(t, w.signsIn(ctx, t, address, secret))
			assert.Equal(t, []refusal.Reason{tc.reason}, w.reasons())
			assert.Zero(t, w.rows(ctx, t)[made.ID].LastUsedAtMs)
		})
	}

	for name, tc := range map[string]struct {
		off               bool
		address, password string
		code              connect.Code
		reason            refusal.Reason
	}{
		"off in the project": {
			off: true, address: "alice@acme.example", password: mailWrong,
			code: connect.CodeFailedPrecondition, reason: refusal.AppPasswordsOff,
		},
		"no address": {
			password: mailWrong, code: connect.CodeInvalidArgument, reason: refusal.AppPasswordCheckNotFilledIn,
		},
		"no password": {
			address: "alice@acme.example", code: connect.CodeInvalidArgument, reason: refusal.AppPasswordCheckNotFilledIn,
		},
		"a password that is too long": {
			address: "alice@acme.example", password: strings.Repeat("a", mostTyped+1),
			code: connect.CodeInvalidArgument, reason: refusal.AppPasswordCheckNotFilledIn,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newMailWorld(t)
			ctx = mailWays(ctx, func(ways *identity.ProjectWays) { ways.AppPasswords = !tc.off })
			found, err := w.Check(mailFrom(ctx, mailServer), tc.address, tc.password)
			mailRefused(t, err, tc.code, tc.reason)
			assert.Empty(t, found)
		})
	}

	t.Run("one as long as it may be is only wrong", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		w.alice(ctx, t)
		assert.Empty(t, w.signsIn(ctx, t, "alice@acme.example", strings.Repeat("a", mostTyped)))
	})

	t.Run("a resource server that is not there is a fault", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		_, err := w.Check(mailFrom(ctx, "nowhere"), "alice@acme.example", mailWrong)
		require.ErrorIs(t, err, errMailFault)
	})

	t.Run("an address that could not be read is a fault", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		w.names.fault = errMailFault
		_, err := w.Check(mailFrom(ctx, mailServer), "alice@acme.example", mailWrong)
		require.ErrorIs(t, err, errMailFault)
	})
}

// locks locks an account until a time, as wrong tries do.
func (w *mailWorld) locks(ctx context.Context, t *testing.T, userID string, untilMs int64) {
	t.Helper()
	w.does(ctx, t, `UPDATE users SET locked_until_ms = $3, failed_login_count = $4 WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(ctx).ID, userID, untilMs, mailMost)
}

// mailSaid collects the statements of a call on a pool of its own, without those that hold a connection to a project.
func mailSaid(cut *storetest.Cut, call func()) []string {
	var said []string
	cut.When(func(sql string) storetest.Fate {
		if !strings.Contains(sql, "set_config") {
			said = append(said, sql)
		}
		return storetest.Answered
	})
	call()
	cut.When(nil)
	return said
}

func TestCheckTakesTheSameReads(t *testing.T) {
	t.Parallel()
	cut := &storetest.Cut{}
	w, ctx := newMailWorld(t, cut.Into)
	alice := w.alice(ctx, t)
	_, right := w.makes(ctx, t, alice.ID, alice.AddressID)
	gone, ended := w.makes(ctx, t, alice.ID, alice.AddressID)
	require.NoError(t, w.Revoke(mailBy(ctx, alice.ID), gone.ID))
	other, _ := newSecret()
	asks := func(address, password string, works bool) []string {
		return mailSaid(cut, func() {
			assert.Equal(t, works, w.signsIn(ctx, t, address, password) != Found{})
		})
	}

	asks("alice@acme.example", right, true) // Its use is written now, and not again within five minutes.
	nobody := asks("nobody@acme.example", right, false)
	require.NotEmpty(t, nobody)
	assert.Equal(t, nobody, asks("alice@acme.example", other, false), "a wrong one")
	assert.Equal(t, nobody, asks("alice@acme.example", ended, false), "one that ended")
	assert.Equal(t, nobody[:len(nobody)-1], asks("alice@acme.example", right, true), "the right one, which is not counted")

	w.locks(ctx, t, alice.ID, mailNow+1)
	assert.Equal(t, nobody, asks("alice@acme.example", other, false), "a wrong one for a locked account")
	assert.Equal(t, nobody[:len(nobody)-1], asks("alice@acme.example", right, true), "the right one for a locked account")
}

func TestCheckCountsGuesses(t *testing.T) {
	t.Parallel()

	t.Run("a wrong one counts, and the last try locks", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		alice := w.alice(ctx, t)
		_, secret := w.makes(ctx, t, alice.ID, alice.AddressID)
		wrong, _ := newSecret()

		for n := 1; n < mailMost; n++ {
			assert.Empty(t, w.signsIn(ctx, t, "alice@acme.example", wrong))
			assert.Equal(t, n, w.wrongs(ctx, t, alice.ID))
		}
		assert.NotEmpty(t, w.signsIn(ctx, t, "alice@acme.example", secret))
		assert.Equal(t, mailMost-1, w.wrongs(ctx, t, alice.ID), "a right one leaves the count")

		assert.Empty(t, w.signsIn(ctx, t, "alice@acme.example", wrong))
		until := mailAsks[int64](ctx, t, w, `SELECT locked_until_ms FROM users WHERE project_id = $1 AND id = $2`, alice.ID)
		assert.Equal(t, mailNow+mailLockMs, until, "sign-in reads the same lock")
		w.reasons()

		assert.Empty(t, w.signsIn(ctx, t, "alice@acme.example", wrong))
		assert.Equal(t, []refusal.Reason{refusal.MailSignInLocked}, w.reasons())
		assert.Equal(t, mailMost, w.wrongs(ctx, t, alice.ID), "a lock counts no more")
		assert.NotEmpty(t, w.signsIn(ctx, t, "alice@acme.example", secret), "nobody guesses the right one")
		until = mailAsks[int64](ctx, t, w, `SELECT locked_until_ms FROM users WHERE project_id = $1 AND id = $2`, alice.ID)
		assert.Equal(t, mailNow+mailLockMs, until, "and it ends no lock")
	})

	t.Run("what is no guess does not count", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		alice := w.alice(ctx, t)
		w.address(ctx, t, alice.ID, "alice@example.com")
		gone, ended := w.makes(ctx, t, alice.ID, alice.AddressID)
		require.NoError(t, w.Revoke(mailBy(ctx, alice.ID), gone.ID))
		_, live := w.makes(ctx, t, alice.ID, alice.AddressID)

		assert.Empty(t, w.signsIn(ctx, t, "alice@acme.example", ended))
		assert.Empty(t, w.signsIn(ctx, t, "alice@example.com", live))
		found, err := w.Check(mailFrom(ctx, calendarServer), "alice@acme.example", live)
		require.NoError(t, err)
		assert.Empty(t, found)
		assert.Equal(t, []refusal.Reason{
			refusal.MailSignInEnded, refusal.MailSignInOtherAddress, refusal.MailSignInOtherService,
		}, w.reasons())
		assert.Zero(t, w.wrongs(ctx, t, alice.ID))
	})

	t.Run("an address nobody has counts nowhere", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		w.alice(ctx, t)
		for range mailMost + 1 {
			assert.Empty(t, w.signsIn(ctx, t, "nobody@acme.example", mailWrong))
		}
		assert.Zero(t, mailAsks[int](ctx, t, w, `SELECT count(*) FROM users WHERE project_id = $1 AND (failed_login_count > 0 OR locked_until_ms > 0)`))
	})

	t.Run("a caller that hangs up is counted", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		alice := w.alice(ctx, t)
		gone, cancel := context.WithCancel(ctx)
		cancel()
		require.NoError(t, w.refused(gone, verdict{reason: refusal.MailSignInWrong, guess: true}, Found{UserID: alice.ID}, mailResource))
		assert.Equal(t, 1, w.wrongs(ctx, t, alice.ID))
	})
}

func TestCheckLogs(t *testing.T) {
	t.Parallel()
	w, ctx := newMailWorld(t)
	alice := w.alice(ctx, t)
	wrong, _ := newSecret()
	assert.Empty(t, w.signsIn(ctx, t, "alice@acme.example", wrong))
	assert.Empty(t, w.signsIn(ctx, t, "nobody@example.com", mailWrong))
	assert.Empty(t, w.signsIn(ctx, t, "no address", mailWrong))

	lines := w.logs.TakeAll()
	require.Len(t, lines, 3)
	said := make([]map[string]any, 0, len(lines))
	for _, line := range lines {
		assert.Equal(t, refusal.MsgRPC, line.Message)
		said = append(said, line.ContextMap())
		mailSaysNone(t, line.ContextMap(), "alice@", "nobody@", "no address", wrong, mailWrong)
	}
	assert.Equal(t, []map[string]any{
		{"reason": string(refusal.MailSignInWrong), "user_id": alice.ID, "tenant_id": alice.TenantID, "resource": mailResource},
		{"reason": string(refusal.MailSignInNobody), "resource": mailResource},
		{"reason": string(refusal.MailSignInNobody), "resource": mailResource},
	}, said)
}

// mailSaysNone asserts that no field of a log line has any of the texts.
func mailSaysNone(t *testing.T, fields map[string]any, texts ...string) {
	t.Helper()
	for name, value := range fields {
		for _, text := range texts {
			assert.NotContains(t, value, text, name)
		}
	}
}

// opensGiven is what a check reads of an app password that is right in every way.
type opensGiven struct {
	c        *identity.Controller
	h        *store.MailHolder
	row      *identity.AppPassword
	resource string
}

// opensRight is the app password of somebody in a company that allows them, for the address with the identifier "one".
func opensRight() opensGiven {
	return opensGiven{
		c:        &identity.Controller{TenantID: "acme", Rule: identity.TenantRule{AppPasswordsAllowed: true}},
		h:        &store.MailHolder{UserID: "alice", IdentifierID: "one", Status: identity.StatusActive, Place: identity.PlaceActive},
		row:      &identity.AppPassword{ID: "made", UserID: "alice", IdentifierID: "one", Resource: mailResource},
		resource: mailResource,
	}
}

func TestOpensMail(t *testing.T) {
	t.Parallel()
	ended := func(g *opensGiven) { g.row.EndedAtMs = 1 }
	closed := func(g *opensGiven) { g.h.Status = identity.StatusDeactivated }
	locked := func(g *opensGiven) { g.h.LockedUntilMs = mailNow + 1 }
	forbids := func(g *opensGiven) { g.c.Rule.AppPasswordsAllowed = false }
	otherService := func(g *opensGiven) { g.resource = otherResource }
	otherAddress := func(g *opensGiven) { g.row.IdentifierID = "two" }
	noPlace := func(g *opensGiven) { g.h.Place = "" }
	noRow := func(g *opensGiven) { g.row = nil }
	ok := verdict{ok: true}

	for name, tc := range map[string]struct {
		change []func(*opensGiven)
		want   verdict
	}{
		"a company that allows them and an active place": {want: ok},
		"no company": {
			change: []func(*opensGiven){noPlace, func(g *opensGiven) { g.c = nil }}, want: ok,
		},
		"locked until just now and no app password": {
			change: []func(*opensGiven){noRow, func(g *opensGiven) { g.h.LockedUntilMs = mailNow }},
			want:   verdict{reason: refusal.MailSignInWrong, guess: true},
		},
		"the issued address with one of its own": {
			change: []func(*opensGiven){func(g *opensGiven) { g.h.IdentifierID, g.row.IdentifierID = "", "" }}, want: ok,
		},
		"nobody": {
			change: []func(*opensGiven){func(g *opensGiven) { g.h, g.row = nil, nil }}, want: verdict{reason: refusal.MailSignInNobody},
		},
		"locked":          {change: []func(*opensGiven){locked}, want: ok},
		"no app password": {change: []func(*opensGiven){noRow}, want: verdict{reason: refusal.MailSignInWrong, guess: true}},
		"ended":           {change: []func(*opensGiven){ended}, want: verdict{reason: refusal.MailSignInEnded}},
		"another service": {change: []func(*opensGiven){otherService}, want: verdict{reason: refusal.MailSignInOtherService}},
		"another address": {change: []func(*opensGiven){otherAddress}, want: verdict{reason: refusal.MailSignInOtherAddress}},
		"the issued address with one of an identifier": {
			change: []func(*opensGiven){func(g *opensGiven) { g.h.IdentifierID = "" }}, want: verdict{reason: refusal.MailSignInOtherAddress},
		},
		"an identifier with one of the issued address": {
			change: []func(*opensGiven){func(g *opensGiven) { g.row.IdentifierID = "" }}, want: verdict{reason: refusal.MailSignInOtherAddress},
		},
		"closed":              {change: []func(*opensGiven){closed}, want: verdict{reason: refusal.MailSignInAccountClosed}},
		"the company forbids": {change: []func(*opensGiven){forbids}, want: verdict{reason: refusal.MailSignInTenantForbids}},
		"no place":            {change: []func(*opensGiven){noPlace}, want: verdict{reason: refusal.MailSignInNoPlace}},
		"a suspended place": {
			change: []func(*opensGiven){func(g *opensGiven) { g.h.Place = identity.PlaceSuspended }}, want: verdict{reason: refusal.MailSignInNoPlace},
		},

		"locked and no app password": {
			change: []func(*opensGiven){noRow, locked}, want: verdict{reason: refusal.MailSignInLocked},
		},
		"locked and ended": {
			change: []func(*opensGiven){ended, locked}, want: verdict{reason: refusal.MailSignInLocked},
		},
		"locked and for another service": {
			change: []func(*opensGiven){otherService, locked}, want: verdict{reason: refusal.MailSignInLocked},
		},
		"locked and for another address": {
			change: []func(*opensGiven){otherAddress, locked}, want: verdict{reason: refusal.MailSignInLocked},
		},
		"locked and closed": {
			change: []func(*opensGiven){closed, locked}, want: verdict{reason: refusal.MailSignInAccountClosed},
		},
		"locked and no place": {
			change: []func(*opensGiven){noPlace, locked}, want: verdict{reason: refusal.MailSignInNoPlace},
		},
		"ended and for another service": {
			change: []func(*opensGiven){otherService, ended}, want: verdict{reason: refusal.MailSignInEnded},
		},
		"for another service and another address": {
			change: []func(*opensGiven){otherAddress, otherService}, want: verdict{reason: refusal.MailSignInOtherService},
		},
		"for another address and closed": {
			change: []func(*opensGiven){closed, otherAddress}, want: verdict{reason: refusal.MailSignInOtherAddress},
		},
		"closed and forbidden": {
			change: []func(*opensGiven){forbids, closed}, want: verdict{reason: refusal.MailSignInAccountClosed},
		},
		"forbidden and no place": {
			change: []func(*opensGiven){noPlace, forbids}, want: verdict{reason: refusal.MailSignInTenantForbids},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			given := opensRight()
			for _, by := range tc.change {
				by(&given)
			}
			assert.Equal(t, tc.want, opens(given.c, given.h, given.row, given.resource, mailNow))
		})
	}
}

func TestPasswordMayServe(t *testing.T) {
	t.Parallel()
	secret, _ := newSecret()
	acme := &identity.Controller{TenantID: "acme"}
	for name, tc := range map[string]struct {
		basicAuth string
		company   *identity.Controller
		password  string
		want      bool
	}{
		"all there":                     {tenantPasswordToo, acme, mailCompanyPassword, true},
		"the project takes none":        {"app_passwords", acme, mailCompanyPassword, false},
		"no company":                    {tenantPasswordToo, nil, mailCompanyPassword, false},
		"what looks like an app's":      {tenantPasswordToo, acme, secret, false},
		"what looks like one in groups": {tenantPasswordToo, acme, secret[:16] + " " + secret[16:], false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, passwordMayServe(identity.ProjectWays{BasicAuth: tc.basicAuth}, tc.company, tc.password))
		})
	}
}

// evan adds Evan, whose account Acme made: their address, their place and their password are all its.
func (w *mailWorld) evan(ctx context.Context, t *testing.T) mailHuman {
	t.Helper()
	acme := w.company(ctx, t, "acme", "acme.example", true)
	evan := w.person(ctx, t, "evan")
	address := w.address(ctx, t, evan, "evan@acme.example")
	w.place(ctx, t, acme, evan, address, identity.PlaceActive)
	w.password(ctx, t, evan, mailCompanyPassword, acme)
	return mailHuman{ID: evan, AddressID: address, TenantID: acme}
}

// holder reads who has an address at a company, as a check does.
func (w *mailWorld) holder(ctx context.Context, t *testing.T, address, tenantID string) *store.MailHolder {
	t.Helper()
	h, err := w.d.Passwords.Holder(ctx, []string{address}, address, tenantID, mailNow)
	require.NoError(t, err)
	return h
}

func TestByPassword(t *testing.T) {
	t.Parallel()
	wrong := verdict{reason: refusal.MailSignInWrong, guess: true}

	for name, tc := range map[string]struct {
		change   func(ctx context.Context, t *testing.T, w *mailWorld, evan mailHuman)
		address  string
		password string
		want     verdict
		opened   bool // asked what the password opens
	}{
		"the company's password where one step is asked": {want: verdict{ok: true}, opened: true},
		"another password": {password: mailWrong, want: wrong},
		"two steps, or a rule without passwords": {
			change: func(_ context.Context, _ *testing.T, w *mailWorld, evan mailHuman) {
				w.reach.asksMore = map[string]bool{evan.TenantID: true}
			},
			want: verdict{reason: refusal.MailSignInTenantForbids}, opened: true,
		},
		"the person's own password": {
			change: func(ctx context.Context, t *testing.T, w *mailWorld, evan mailHuman) {
				t.Helper()
				w.does(ctx, t, `DELETE FROM credentials_under_tenant WHERE project_id = $1 AND user_id = $2`, identity.ProjectOf(ctx).ID, evan.ID)
			},
			want: wrong,
		},
		"another company's": {
			change: func(ctx context.Context, t *testing.T, w *mailWorld, evan mailHuman) {
				t.Helper()
				w.password(ctx, t, evan.ID, mailCompanyPassword, w.company(ctx, t, "beta", "beta.example", true))
			},
			want: wrong,
		},
		"one to be changed first": {
			change: func(ctx context.Context, t *testing.T, w *mailWorld, evan mailHuman) {
				t.Helper()
				w.does(ctx, t, `UPDATE users SET password_change_required = true WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, evan.ID)
			},
			want: wrong,
		},
		"no password": {
			change: func(ctx context.Context, t *testing.T, w *mailWorld, evan mailHuman) {
				t.Helper()
				w.does(ctx, t, `UPDATE users SET password_hash = '' WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, evan.ID)
			},
			want: wrong,
		},
		"a suspended company": {
			change: func(ctx context.Context, t *testing.T, w *mailWorld, evan mailHuman) {
				t.Helper()
				w.suspend(ctx, t, evan.TenantID)
			},
			want: verdict{reason: refusal.MailSignInNoPlace, guess: true},
		},
		"a suspended place": {
			change: func(ctx context.Context, t *testing.T, w *mailWorld, evan mailHuman) {
				t.Helper()
				w.place(ctx, t, evan.TenantID, evan.ID, evan.AddressID, identity.PlaceSuspended)
			},
			want: verdict{reason: refusal.MailSignInNoPlace, guess: true},
		},
		"closed": {
			change: func(ctx context.Context, t *testing.T, w *mailWorld, evan mailHuman) {
				t.Helper()
				w.status(ctx, t, evan.ID, identity.StatusPendingDeletion)
			},
			want: verdict{reason: refusal.MailSignInAccountClosed, guess: true},
		},
		"locked": {
			change: func(ctx context.Context, t *testing.T, w *mailWorld, evan mailHuman) {
				t.Helper()
				w.locks(ctx, t, evan.ID, mailNow+1)
			},
			want: verdict{reason: refusal.MailSignInLocked},
		},
		"nobody": {address: "nobody@acme.example", want: verdict{reason: refusal.MailSignInNobody}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newMailWorld(t)
			evan := w.evan(ctx, t)
			if tc.change != nil {
				tc.change(ctx, t, w, evan)
			}
			address, password := "evan@acme.example", mailCompanyPassword
			if tc.address != "" {
				address = tc.address
			}
			if tc.password != "" {
				password = tc.password
			}
			got, err := w.byPassword(ctx, identity.Controller{TenantID: evan.TenantID}, w.holder(ctx, t, address, evan.TenantID), password)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			if !tc.opened {
				assert.Empty(t, w.reach.asked)
				return
			}
			assert.Equal(t, []identity.SessionProof{{Way: identity.WayPassword, ProvedAtMs: mailNow}}, w.reach.asked)
		})
	}

	t.Run("a longer one that begins with it", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		evan := w.evan(ctx, t)
		longest := strings.Repeat("nine green ", 7)[:mostHashed]
		w.password(ctx, t, evan.ID, longest, evan.TenantID)
		h := w.holder(ctx, t, "evan@acme.example", evan.TenantID)
		c := identity.Controller{TenantID: evan.TenantID}

		got, err := w.byPassword(ctx, c, h, longest)
		require.NoError(t, err)
		assert.Equal(t, verdict{ok: true}, got)
		got, err = w.byPassword(ctx, c, h, longest+"b")
		require.NoError(t, err)
		assert.Equal(t, wrong, got)
	})

	t.Run("locked or changed while it was compared", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		evan := w.evan(ctx, t)
		h := w.holder(ctx, t, "evan@acme.example", evan.TenantID)
		w.locks(ctx, t, evan.ID, mailNow+1)
		got, err := w.byPassword(ctx, identity.Controller{TenantID: evan.TenantID}, h, mailCompanyPassword)
		require.NoError(t, err)
		assert.Equal(t, wrong, got)

		w.locks(ctx, t, evan.ID, 0)
		w.password(ctx, t, evan.ID, mailWrong, evan.TenantID)
		got, err = w.byPassword(ctx, identity.Controller{TenantID: evan.TenantID}, h, mailCompanyPassword)
		require.NoError(t, err)
		assert.Equal(t, wrong, got)
	})

	t.Run("what it opens cannot be read", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		evan := w.evan(ctx, t)
		w.reach.fault = errMailFault
		h := w.holder(ctx, t, "evan@acme.example", evan.TenantID)
		_, err := w.byPassword(ctx, identity.Controller{TenantID: evan.TenantID}, h, mailCompanyPassword)
		require.ErrorIs(t, err, errMailFault)
	})
}

func TestByPasswordAlwaysCompares(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		change  func(*store.MailHolder) *store.MailHolder
		dummies int64
	}{
		"their own hash": {change: func(h *store.MailHolder) *store.MailHolder { return h }, dummies: 0},
		"nobody":         {change: func(*store.MailHolder) *store.MailHolder { return nil }, dummies: 1},
		"locked": {change: func(h *store.MailHolder) *store.MailHolder {
			h.LockedUntilMs = mailNow + 1
			return h
		}, dummies: 1},
		"closed": {change: func(h *store.MailHolder) *store.MailHolder {
			h.Status = identity.StatusDeactivated
			return h
		}, dummies: 1},
		"no place": {change: func(h *store.MailHolder) *store.MailHolder {
			h.Place = ""
			return h
		}, dummies: 1},
		"no password": {change: func(h *store.MailHolder) *store.MailHolder {
			h.PasswordHash = ""
			return h
		}, dummies: 1},
		"one to be changed first": {change: func(h *store.MailHolder) *store.MailHolder {
			h.ChangeFirst = true
			return h
		}, dummies: 1},
		"the person's own": {change: func(h *store.MailHolder) *store.MailHolder {
			h.PasswordOf = ""
			return h
		}, dummies: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newMailWorld(t)
			evan := w.evan(ctx, t)
			h := tc.change(w.holder(ctx, t, "evan@acme.example", evan.TenantID))
			_, err := w.byPassword(ctx, identity.Controller{TenantID: evan.TenantID}, h, mailWrong)
			require.NoError(t, err)
			assert.Equal(t, tc.dummies, w.dummies.Load())
		})
	}
}

func TestUsed(t *testing.T) {
	t.Parallel()
	cut := &storetest.Cut{}
	w, ctx := newMailWorld(t, cut.Into)
	alice := w.alice(ctx, t)
	made, secret := w.makes(ctx, t, alice.ID, alice.AddressID)
	lastUsed := func() int64 { return w.rows(ctx, t)[made.ID].LastUsedAtMs }
	use := func() []string {
		row := w.rows(ctx, t)[made.ID]
		return mailSaid(cut, func() { w.used(ctx, row) })
	}

	assert.Len(t, use(), 1)
	assert.Equal(t, mailNow, lastUsed(), "the first time")

	w.clock.Add(usedAgainMs - 1)
	assert.Empty(t, use(), "again within five minutes")
	assert.Equal(t, mailNow, lastUsed())

	w.clock.Add(1)
	assert.Len(t, use(), 1)
	assert.Equal(t, mailNow+usedAgainMs, lastUsed(), "after")

	w.clock.Add(usedAgainMs)
	cut.When(func(sql string) storetest.Fate {
		if strings.Contains(sql, "UPDATE app_passwords") {
			return storetest.Lost
		}
		return storetest.Answered
	})
	assert.Equal(t, made.ID, w.signsIn(ctx, t, "alice@acme.example", secret).AppPasswordID, "a write that fails still answers")
	cut.When(nil)
	lines := w.logs.TakeAll()
	require.Len(t, lines, 1)
	assert.Equal(t, zapcore.ErrorLevel, lines[0].Level)
	assert.Equal(t, made.ID, lines[0].ContextMap()["app_password_id"])
	assert.Equal(t, mailNow+usedAgainMs, lastUsed())
}
