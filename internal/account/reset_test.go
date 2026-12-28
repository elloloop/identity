package account

import (
	"context"
	"errors"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// answered does what was left for after the answers.
func (w *passwordsWorld) answered() {
	w.mu.Lock()
	later := w.later
	w.later = nil
	w.mu.Unlock()
	for _, do := range later {
		do()
	}
}

// wants asks for a link to an address whose mailbox does not open with this login.
func (w *passwordsWorld) wants(ctx context.Context, r Reset) error {
	askAdmin, err := w.RequestPasswordReset(ctx, r)
	if askAdmin {
		return errors.New("the answer sends them to an admin")
	}
	return err
}

// asks asks for a link and returns the token of the one that was mailed, or nothing where none was.
func (w *passwordsWorld) asks(ctx context.Context, t *testing.T, r Reset) string {
	t.Helper()
	before := len(w.mails(tellReset))
	require.NoError(t, w.wants(ctx, r))
	w.answered()
	mails := w.mails(tellReset)[before:]
	if len(mails) == 0 {
		return ""
	}
	require.Len(t, mails, 1)
	require.NotEmpty(t, mails[0].secret["link"])
	return mails[0].secret["link"]
}

// spent says whether the first link an account was mailed is used up.
func (w *passwordsWorld) spent(ctx context.Context, t *testing.T, userID string) bool {
	t.Helper()
	links := w.links(ctx, t, userID)
	require.NotEmpty(t, links)
	return links[0].ConsumedAtMs != 0
}

// resetLines returns the log lines about links.
func (w *passwordsWorld) resetLines() []observer.LoggedEntry {
	return w.logs.Filter(func(line observer.LoggedEntry) bool { return strings.HasPrefix(line.Message, "reset_") }).All()
}

// resetLine returns the one log line about links there is.
func (w *passwordsWorld) resetLine(t *testing.T) observer.LoggedEntry {
	t.Helper()
	lines := w.resetLines()
	require.Len(t, lines, 1)
	return lines[0]
}

// endName takes the first identifier off an account, or has a company take it back.
func (w *passwordsWorld) endName(ctx context.Context, t *testing.T, userID, reason, tenantID string) {
	t.Helper()
	rows, err := w.Of(ctx, userID)
	require.NoError(t, err)
	require.NotEmpty(t, rows)
	ended, err := w.d.Identifiers.End(ctx, []string{rows[0].ID}, reason, tenantID, w.now())
	require.NoError(t, err)
	require.Len(t, ended, 1)
}

func TestRequestPasswordReset(t *testing.T) {
	t.Parallel()

	t.Run("known and unknown get one answer, and the store is not read before it", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		w, ctx := newPasswordsWorld(t, cut.Into)
		alice := w.person(ctx, t, passwordsFirst, passwordsAddress("alice@example.com"))
		cut.When(func(string) storetest.Fate { return storetest.Lost })
		for _, address := range []string{"alice@example.com", "nobody@example.com"} {
			require.NoError(t, w.wants(ctx, Reset{Email: address}))
		}
		assert.Len(t, w.later, 2)
		assert.Empty(t, w.resetLines(), "nothing is known of either yet")

		cut.When(nil)
		assert.Empty(t, w.links(ctx, t, alice))
		w.answered()
		assert.Len(t, w.links(ctx, t, alice), 1)
		assert.Len(t, w.mails(tellReset), 1)
	})
	t.Run("what was asked is handed on", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		w.person(ctx, t, "", passwordsAddress("alice@example.com"))
		w.asks(ctx, t, Reset{Email: " Alice@Example.com ", ReturnTo: " " + passwordsPage + " "})
		mails := w.mails(tellReset)
		require.Len(t, mails, 1)
		assert.Equal(t, "alice@example.com", mails[0].about.Typed)
		assert.Equal(t, map[string]string{"expires_in": "3600", "redirect": passwordsPage}, mails[0].about.Fields)
	})
	t.Run("off", func(t *testing.T) {
		t.Parallel()
		for name, off := range map[string]func(ctx context.Context, w *passwordsWorld) context.Context{
			"the project says so": func(ctx context.Context, w *passwordsWorld) context.Context {
				w.policy.ResetMs = 0
				return ctx
			},
			"there is no page to lead to": func(ctx context.Context, _ *passwordsWorld) context.Context {
				project := identity.ProjectOf(ctx)
				project.Look.LinkBase = ""
				return identity.WithProject(ctx, project)
			},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				w, ctx := newPasswordsWorld(t)
				w.person(ctx, t, passwordsFirst, passwordsAddress("alice@example.com"))
				require.NoError(t, w.wants(off(ctx, w), Reset{Email: "alice@example.com"}))
				assert.Empty(t, w.later)
				assert.Equal(t, "reset_off", w.resetLine(t).Message)
			})
		}
	})
	t.Run("a mailbox that opens with this login", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		acme := w.company(ctx, t, "acme.example", 0)
		w.companies["acme.example"].MailboxesHere = true
		w.person(ctx, t, passwordsFirst, passwordsAddress("alice@acme.example"))
		on := w.policy.ResetMs
		for _, resetMs := range []int64{on, 0} {
			w.policy.ResetMs = resetMs
			for _, address := range []string{"alice@acme.example", "Alice@ACME.Example", "nobody@acme.example"} {
				askAdmin, err := w.RequestPasswordReset(ctx, Reset{Email: address})
				require.NoError(t, err)
				assert.True(t, askAdmin, address)
			}
		}
		assert.Empty(t, w.later, "nobody is looked for")
		lines := w.resetLines()
		require.Len(t, lines, 6)
		for _, line := range lines {
			assert.Equal(t, "reset_mailbox_here", line.Message)
			assert.Equal(t, map[string]any{"tenant_id": acme}, line.ContextMap())
		}

		w.policy.ResetMs = on
		w.companies["acme-old.example"] = &identity.Controller{TenantID: acme, Domain: "acme.example", VerifiedAtMs: 1}
		require.NoError(t, w.wants(ctx, Reset{Email: "alice@acme-old.example"}), "another name of it has a mark of its own")
		assert.Len(t, w.later, 1)
	})
	t.Run("no address", func(t *testing.T) {
		t.Parallel()
		for _, typed := range []string{"", "alice", "alice@", "@example.com", "alice@example.com, bob@example.com"} {
			w, ctx := newPasswordsWorld(t)
			require.NoError(t, w.wants(ctx, Reset{Email: typed}), typed)
			assert.Empty(t, w.later, typed)
			line := w.resetLine(t)
			assert.Equal(t, "reset_no_address", line.Message)
			assert.Equal(t, map[string]any{"reason": string(refusal.IdentifierInvalid)}, line.ContextMap())
		}
	})
	t.Run("a page that is not the project's", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		w.person(ctx, t, passwordsFirst, passwordsAddress("alice@example.com"))
		var said []string
		for _, address := range []string{"alice@example.com", "nobody@example.com", "no address"} {
			err := w.wants(ctx, Reset{Email: address, ReturnTo: "https://elsewhere.example/"})
			passwordsRefused(t, err, connect.CodeInvalidArgument, refusal.PasswordResetPageInvalid)
			said = append(said, err.Error())
		}
		assert.Equal(t, said[0], said[1])
		assert.Equal(t, said[0], said[2])
		assert.Empty(t, w.later)
	})
	t.Run("no room", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		w.full = true
		require.NoError(t, w.wants(ctx, Reset{Email: "alice@example.com"}))
		line := w.resetLine(t)
		assert.Equal(t, "reset_dropped", line.Message)
		assert.Equal(t, zap.WarnLevel, line.Level)
	})
	t.Run("what it reads for everybody does not answer", func(t *testing.T) {
		t.Parallel()
		for _, call := range []string{"policies", "returns", "controller"} {
			w, ctx := newPasswordsWorld(t)
			w.down[call] = true
			err := w.wants(ctx, Reset{Email: "alice@example.com", ReturnTo: passwordsPage})
			passwordsFault(t, err)
			require.ErrorIs(t, err, errPasswordsDown, call)
			assert.Empty(t, w.later, call)
		}
	})
}

func TestRequestPasswordResetTime(t *testing.T) {
	t.Parallel()
	cut := &storetest.Cut{}
	w, ctx := newPasswordsWorld(t, cut.Into)
	w.company(ctx, t, "acme.example", 0)
	w.person(ctx, t, passwordsFirst, passwordsAddress("alice@example.com"))
	w.person(ctx, t, passwordsFirst, passwordsAddress("bob@acme.example"))
	off := w.person(ctx, t, passwordsFirst, passwordsAddress("carol@example.com"))
	_, err := w.d.Users.SetStatus(ctx, off, identity.StatusActive, identity.StatusDeactivated, 1)
	require.NoError(t, err)

	for _, address := range []string{
		"alice@example.com", "bob@acme.example", "carol@example.com", "nobody@example.com", "nobody@acme.example",
	} {
		asked := 0
		cut.When(func(string) storetest.Fate {
			asked++
			return storetest.Answered
		})
		require.NoError(t, w.wants(ctx, Reset{Email: address}))
		cut.When(nil)
		assert.Zero(t, asked, "the database is asked nothing before %s is answered", address)
		assert.Empty(t, w.counted, "nor is anything counted for %s", address)
	}
	assert.Len(t, w.later, 5, "each is looked at after its answer")
}

// Whoever reads the mail of an address that its company keeps for nobody is told that it is shared. No link goes there.
func TestResetForAnAddressKeptForNobody(t *testing.T) {
	t.Parallel()
	const shared = "info@acme.example"
	world := func(t *testing.T) (*passwordsWorld, context.Context, string) {
		t.Helper()
		w, ctx := newPasswordsWorld(t)
		acme := w.company(ctx, t, "acme.example", 0)
		require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error {
			return w.kept.Add(ctx, identity.KeptAddress{
				ProjectID: identity.ProjectOf(ctx).ID, TenantID: acme, Value: shared, Address: shared, Domain: "acme.example",
				KeptBy: "admin", CreatedAtMs: 1, UpdatedAtMs: 1,
			})
		}))
		return w, ctx, acme
	}

	t.Run("is told, as often as a link would go", func(t *testing.T) {
		t.Parallel()
		w, ctx, acme := world(t)
		ctx = identity.WithCaller(ctx, identity.Caller{Language: "de"})
		for range w.policy.ResetMost + 1 {
			w.mailReset(ctx, passwordsAddress(shared).Name(), Reset{})
		}
		mails := w.mails("address_kept")
		require.Len(t, mails, w.policy.ResetMost)
		assert.Equal(t, identity.Told{
			ProjectID: identity.ProjectOf(ctx).ID, TenantID: acme, Typed: shared, Language: "de",
		}, mails[0].about)
		assert.Empty(t, w.mails(tellReset))
		lines := w.resetLines()
		assert.Equal(t, "reset_address_kept", lines[0].Message)
		assert.Equal(t, "reset_too_many", lines[len(lines)-1].Message)
		assert.NotContains(t, w.logged(), "@")
	})
	t.Run("the project keeps it out", func(t *testing.T) {
		t.Parallel()
		w, ctx, _ := world(t)
		w.keptOut[shared] = true
		w.mailReset(ctx, passwordsAddress(shared).Name(), Reset{})
		assert.Empty(t, w.mails("address_kept"))
		assert.Equal(t, "reset_kept_out", w.resetLine(t).Message)
	})
	t.Run("something does not answer", func(t *testing.T) {
		t.Parallel()
		for _, call := range []string{"access", "policies", "limiter"} {
			w, ctx, _ := world(t)
			w.down[call] = true
			w.mailReset(ctx, passwordsAddress(shared).Name(), Reset{})
			assert.Equal(t, "reset_failed", w.resetLine(t).Message, call)
			assert.Empty(t, w.mails("address_kept"), call)
		}
	})
}

func TestCheckPage(t *testing.T) {
	t.Parallel()
	w, ctx := newPasswordsWorld(t)
	for name, c := range map[string]struct {
		page  string
		taken bool
	}{
		"none":                            {"", true},
		"one of the project's":            {passwordsPage, true},
		"a page that only begins like it": {passwordsPage + ".elsewhere.example", false},
		"another host":                    {"https://elsewhere.example/account", false},
		"a script":                        {"javascript:alert(1)", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := w.checkPage(ctx, c.page)
			if c.taken {
				require.NoError(t, err)
				return
			}
			passwordsRefused(t, err, connect.CodeInvalidArgument, refusal.PasswordResetPageInvalid)
		})
	}
	t.Run("the project's pages cannot be read", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		w.down["returns"] = true
		passwordsFault(t, w.checkPage(ctx, passwordsPage))
		require.NoError(t, w.checkPage(ctx, ""), "without a page nothing is read")
	})
}

func TestMailReset(t *testing.T) {
	t.Parallel()
	const work, own = "alice@acme.example", "alice@example.com"
	phone := identity.Identifier{Kind: identity.KindPhone, Value: "+15550100"}
	in := func(state, use, address string) identity.Identifier {
		name := passwordsAddress(address)
		name.State, name.Use = state, use
		return name
	}
	for name, c := range map[string]struct {
		typed    string
		password string
		names    []identity.Identifier
		// before is what happened to the account since.
		before func(ctx context.Context, t *testing.T, w *passwordsWorld, alice, acme string)
		line   string
	}{
		"mailed":                        {own, passwordsFirst, []identity.Identifier{passwordsAddress(own)}, nil, "reset_requested"},
		"mailed to one of several":      {own, passwordsFirst, []identity.Identifier{phone, passwordsAddress(own)}, nil, "reset_requested"},
		"mailed for the first password": {own, "", []identity.Identifier{passwordsAddress(own)}, nil, "reset_requested"},
		"nobody has it":                 {"bob@example.com", passwordsFirst, []identity.Identifier{passwordsAddress(own)}, nil, "reset_unknown"},
		"it was never proved": {
			own, passwordsFirst, []identity.Identifier{in(identity.IdentifierUnproved, identity.ForSignIn, own)}, nil, "reset_unknown",
		},
		"it is only offered": {
			own, passwordsFirst, []identity.Identifier{in(identity.IdentifierOffered, identity.ForSignIn, own)}, nil, "reset_unknown",
		},
		"a directory switched it off": {
			work, "", []identity.Identifier{in(identity.IdentifierSuspended, identity.ForSignIn, work)}, nil, "reset_unknown",
		},
		"its company took it back": {
			work, passwordsFirst,
			[]identity.Identifier{passwordsAddress(work)},
			func(ctx context.Context, t *testing.T, w *passwordsWorld, alice, acme string) {
				t.Helper()
				w.endName(ctx, t, alice, "removed", acme)
			}, "reset_unknown",
		},
		"it only gets the account back": {
			own, passwordsFirst, []identity.Identifier{phone, in(identity.IdentifierActive, identity.ForRecovery, own)}, nil, "reset_not_own",
		},
		"a work address beside a phone of their own": {
			work, "", []identity.Identifier{passwordsAddress(work), phone}, nil, "reset_not_own",
		},
		"a work address beside a password of their own": {
			work, passwordsFirst, []identity.Identifier{passwordsAddress(work)}, nil, "reset_not_own",
		},
		"the only address of an account its company holds": {
			work, "", []identity.Identifier{passwordsAddress(work)}, nil, "reset_requested",
		},
		"a company's account": {
			work, passwordsFirst,
			[]identity.Identifier{passwordsAddress(work)},
			func(ctx context.Context, t *testing.T, w *passwordsWorld, alice, acme string) {
				t.Helper()
				w.markFor(ctx, t, alice, acme)
				_, err := w.db.Exec(ctx, `UPDATE users SET managed_by_tenant_id = $3 WHERE project_id = $1 AND id = $2`,
					identity.ProjectOf(ctx).ID, alice, acme)
				require.NoError(t, err)
			}, "reset_requested",
		},
		"the account is switched off": {
			own, passwordsFirst,
			[]identity.Identifier{passwordsAddress(own)},
			func(ctx context.Context, t *testing.T, w *passwordsWorld, alice, _ string) {
				t.Helper()
				was, err := w.d.Users.SetStatus(ctx, alice, identity.StatusActive, identity.StatusDeactivated, 1)
				require.NoError(t, err)
				require.True(t, was)
			}, "reset_account_unsuited",
		},
		"the account was merged into another": {
			own, passwordsFirst,
			[]identity.Identifier{passwordsAddress(own)},
			func(ctx context.Context, t *testing.T, w *passwordsWorld, alice, _ string) {
				t.Helper()
				require.NoError(t, w.d.Users.SetMerged(ctx, alice, w.person(ctx, t, ""), 1))
			}, "reset_account_unsuited",
		},
		"the account waits for its deletion, which signing in calls off": {
			own, passwordsFirst,
			[]identity.Identifier{passwordsAddress(own)},
			func(ctx context.Context, t *testing.T, w *passwordsWorld, alice, _ string) {
				t.Helper()
				was, err := w.d.Users.SetDeletion(ctx, alice, passwordsStart+passwordsHour, 1)
				require.NoError(t, err)
				require.True(t, was)
			}, "reset_requested",
		},
		"the project keeps the address out": {
			own, passwordsFirst,
			[]identity.Identifier{passwordsAddress(own)},
			func(_ context.Context, t *testing.T, w *passwordsWorld, _, _ string) {
				t.Helper()
				w.keptOut[own] = true
			}, "reset_kept_out",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newPasswordsWorld(t)
			acme := w.company(ctx, t, "acme.example", 0)
			alice := w.person(ctx, t, c.password, c.names...)
			if c.before != nil {
				c.before(ctx, t, w, alice, acme)
			}
			n, err := w.Typed(ctx, identity.KindEmail, c.typed)
			require.NoError(t, err)
			w.mailReset(ctx, n, Reset{})

			line := w.resetLine(t)
			assert.Equal(t, c.line, line.Message)
			if c.line == "reset_unknown" {
				assert.Empty(t, line.ContextMap(), "nobody is named")
			} else {
				assert.Equal(t, map[string]any{"user_id": alice}, line.ContextMap())
			}
			assert.NotContains(t, w.logged(), "@")

			if c.line != "reset_requested" {
				assert.Empty(t, w.mails(tellReset))
				assert.Empty(t, w.links(ctx, t, alice))
				assert.Empty(t, w.audited(auditPasswordReset, alice))
				return
			}
			mails := w.mails(tellReset)
			require.Len(t, mails, 1)
			assert.Equal(t, c.typed, mails[0].about.Typed)
			assert.Len(t, w.links(ctx, t, alice), 1)
			lines := w.audited(auditPasswordReset, alice)
			require.Len(t, lines, 1)
			assert.JSONEq(t, `{"step":"requested"}`, string(lines[0].Details))
		})
	}

	t.Run("the fourth within the window", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice := w.person(ctx, t, passwordsFirst, passwordsAddress(own), passwordsAddress("alice.b@example.com"))
		n, other := passwordsAddress(own).Name(), passwordsAddress("alice.b@example.com").Name()
		for range w.policy.ResetMost {
			w.mailReset(ctx, n, Reset{})
		}
		require.Len(t, w.links(ctx, t, alice), 3)

		w.mailReset(ctx, n, Reset{})
		lines := w.resetLines()
		assert.Equal(t, "reset_too_many", lines[len(lines)-1].Message)
		assert.Len(t, w.links(ctx, t, alice), 3)
		w.mailReset(ctx, other, Reset{})
		assert.Len(t, w.links(ctx, t, alice), 4, "it is counted for each address")

		w.clock.Add(w.policy.ResetWindowMs)
		w.mailReset(ctx, n, Reset{})
		assert.Len(t, w.links(ctx, t, alice), 5)
		assert.Len(t, w.mails(tellReset), 5)
	})
	t.Run("an address that is kept as its digest, under the key from before", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		project := identity.ProjectOf(ctx)
		project.Ways.AddressesKept = keptDigestOfWork
		ctx = identity.WithProject(ctx, project)
		w.company(ctx, t, "acme.example", 0)
		kept := passwordsDigest(1, work)
		alice := w.person(ctx, t, "", identity.Identifier{
			Kind: identity.KindEmail, Value: kept, Domain: "acme.example", ValueKeyVersion: 1,
		})
		token := w.asks(ctx, t, Reset{Email: work})
		require.NotEmpty(t, token)
		assert.Equal(t, work, w.mails(tellReset)[0].about.Typed, "the mail goes to what was typed")
		assert.Equal(t, kept, w.links(ctx, t, alice)[0].Address, "and what stays is what the project keeps")

		require.NoError(t, w.ConfirmPasswordReset(ctx, token, passwordsNext))
		assert.True(t, w.opensWith(ctx, t, alice, passwordsNext))
	})
	t.Run("something does not answer", func(t *testing.T) {
		t.Parallel()
		for _, call := range []string{"access", "policies", "limiter", "audit"} {
			w, ctx := newPasswordsWorld(t)
			alice := w.person(ctx, t, passwordsFirst, passwordsAddress(own))
			w.down[call] = true
			w.mailReset(ctx, passwordsAddress(own).Name(), Reset{})

			line := w.resetLine(t)
			assert.Equal(t, "reset_failed", line.Message, call)
			assert.Equal(t, zap.ErrorLevel, line.Level, call)
			assert.Equal(t, alice, line.ContextMap()["user_id"], call)
			assert.Empty(t, w.mails(tellReset), call)
			assert.Empty(t, w.links(ctx, t, alice), call)
			assert.NotContains(t, w.logged(), "@", call)
		}
	})
	t.Run("the database does not answer", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		w, ctx := newPasswordsWorld(t, cut.Into)
		cut.When(func(string) storetest.Fate { return storetest.Lost })
		w.mailReset(ctx, passwordsAddress(own).Name(), Reset{})
		assert.Equal(t, "reset_failed", w.resetLine(t).Message)
		assert.NotContains(t, w.logged(), "@")
	})
}

func TestMayReset(t *testing.T) {
	t.Parallel()
	person := identity.User{Kind: identity.UserKindHuman, Status: identity.StatusActive}
	but := func(change func(u *identity.User)) identity.User {
		u := person
		change(&u)
		return u
	}
	for name, c := range map[string]struct {
		u    identity.User
		want bool
	}{
		"a person":                 {person, true},
		"waits for its deletion":   {but(func(u *identity.User) { u.Status = identity.StatusPendingDeletion }), true},
		"switched off":             {but(func(u *identity.User) { u.Status = identity.StatusDeactivated }), false},
		"invited":                  {but(func(u *identity.User) { u.Status = identity.StatusInvited }), false},
		"merged into another":      {but(func(u *identity.User) { u.MergedIntoUserID = "another" }), false},
		"nobody said who they are": {but(func(u *identity.User) { u.IsAnonymous = true }), false},
		"a non-human identity":     {but(func(u *identity.User) { u.Kind = identity.UserKindNonHuman }), false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, mayReset(c.u))
		})
	}
}

func TestMayMailReset(t *testing.T) {
	t.Parallel()
	const asked = "the address"
	address := func(state, use string) identity.Identifier {
		return identity.Identifier{ID: asked, Kind: identity.KindEmail, Domain: "acme.example", State: state, Use: use}
	}
	active := address(identity.IdentifierActive, identity.ForSignIn)
	second := identity.Identifier{
		ID: "another", Kind: identity.KindEmail, Domain: "beta.example", State: identity.IdentifierActive, Use: identity.ForSignIn,
	}
	passkey := identity.Credential{Kind: door.HeldPasskey, ID: "passkey"}
	password := identity.Credential{Kind: door.HeldPassword}
	authenticator := identity.Credential{Kind: door.HeldAuthenticator}
	acme := map[string]string{asked: "acme"}
	marked := func(kind, id string) identity.CredentialUnderTenant {
		return identity.CredentialUnderTenant{Kind: kind, CredentialID: id, TenantID: "acme"}
	}
	for name, c := range map[string]struct {
		v    identity.Visitor
		want bool
	}{
		"nobody's domain": {identity.Visitor{Identifiers: []identity.Identifier{active}}, true},
		"nobody's domain, beside other ways": {identity.Visitor{
			Identifiers: []identity.Identifier{active, second}, Credentials: []identity.Credential{passkey, password},
		}, true},
		"a company's beside an own passkey": {identity.Visitor{
			Identifiers: []identity.Identifier{active}, ControlledBy: acme, Credentials: []identity.Credential{passkey},
		}, false},
		"a company's beside an own address": {identity.Visitor{
			Identifiers: []identity.Identifier{active, second}, ControlledBy: acme,
		}, false},
		"a company's alone": {identity.Visitor{Identifiers: []identity.Identifier{active}, ControlledBy: acme}, true},
		"a company's beside a passkey that is the company's too": {identity.Visitor{
			Identifiers: []identity.Identifier{active}, ControlledBy: acme, Credentials: []identity.Credential{passkey},
			UnderTenant: []identity.CredentialUnderTenant{marked(door.HeldPasskey, "passkey")},
		}, true},
		"a company's beside an authenticator, which opens nothing alone": {identity.Visitor{
			Identifiers: []identity.Identifier{active}, ControlledBy: acme, Credentials: []identity.Credential{authenticator},
		}, true},
		"marked, and all there is": {identity.Visitor{
			Identifiers: []identity.Identifier{active},
			UnderTenant: []identity.CredentialUnderTenant{marked(door.HeldIdentifier, asked)},
		}, true},
		"marked, beside an own address": {identity.Visitor{
			Identifiers: []identity.Identifier{active, second},
			UnderTenant: []identity.CredentialUnderTenant{marked(door.HeldIdentifier, asked)},
		}, false},
		"two companies'": {identity.Visitor{
			Identifiers: []identity.Identifier{active, second}, ControlledBy: map[string]string{asked: "acme", "another": "beta"},
		}, false},
		"the person's own beside a company's": {identity.Visitor{
			Identifiers: []identity.Identifier{active, second}, ControlledBy: map[string]string{"another": "beta"},
		}, true},
		"a work address where only public mail is a person's own": {identity.Visitor{
			Project: identity.ProjectWays{OwnAddresses: onlyPublicMail}, Identifiers: []identity.Identifier{active},
		}, false},
		"the same on a company's domain, and all there is": {identity.Visitor{
			Project: identity.ProjectWays{OwnAddresses: onlyPublicMail}, Identifiers: []identity.Identifier{active}, ControlledBy: acme,
		}, true},
		"public mail where only that is a person's own": {identity.Visitor{
			Project: identity.ProjectWays{OwnAddresses: onlyPublicMail}, Identifiers: []identity.Identifier{active},
			PublicMail: map[string]bool{asked: true},
		}, true},
		"for recovery": {identity.Visitor{
			Identifiers: []identity.Identifier{address(identity.IdentifierActive, identity.ForRecovery)},
		}, false},
		"a mailbox that opens with this login": {identity.Visitor{
			Identifiers: []identity.Identifier{active}, ControlledBy: acme, MailboxesHere: map[string]bool{asked: true},
		}, false},
		"beside a mailbox that opens with this login": {identity.Visitor{
			Identifiers: []identity.Identifier{active, second}, ControlledBy: map[string]string{"another": "beta"},
			MailboxesHere: map[string]bool{"another": true},
		}, true},
		"suspended": {identity.Visitor{
			Identifiers: []identity.Identifier{address(identity.IdentifierSuspended, identity.ForSignIn)}, ControlledBy: acme,
		}, false},
		"offered": {identity.Visitor{
			Identifiers: []identity.Identifier{address(identity.IdentifierOffered, identity.ForSignIn)},
		}, false},
		"unproved": {identity.Visitor{
			Identifiers: []identity.Identifier{address(identity.IdentifierUnproved, identity.ForSignIn)},
		}, false},
		"no address": {identity.Visitor{Identifiers: []identity.Identifier{{
			ID: asked, Kind: identity.KindPhone, State: identity.IdentifierActive, Use: identity.ForSignIn,
		}}}, false},
		"not the account's": {identity.Visitor{Identifiers: []identity.Identifier{second}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, mayMailReset(c.v, asked))
		})
	}
}

func TestSendReset(t *testing.T) {
	t.Parallel()
	to := passwordsAddress("alice@example.com").Name()
	send := func(ctx context.Context, t *testing.T, w *passwordsWorld, n identity.Name, r Reset, asked string) (string, error) {
		t.Helper()
		alice := w.person(ctx, t, passwordsFirst, passwordsAddress("alice@example.com"))
		u := w.user(ctx, t, alice)
		return alice, w.db.InTx(ctx, func(ctx context.Context) error { return w.sendReset(ctx, u, n, r, asked) })
	}

	t.Run("the link has the token and nothing else has", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice, err := send(identity.WithCaller(ctx, identity.Caller{Language: "hi"}), t, w, to, Reset{ReturnTo: passwordsPage}, "")
		require.NoError(t, err)

		mails := w.mails(tellReset)
		require.Len(t, mails, 1)
		token := mails[0].secret["link"]
		assert.Regexp(t, `^[0-9a-f]{64}$`, token)
		assert.Len(t, mails[0].secret, 1)
		assert.Equal(t, identity.Told{
			ProjectID: identity.ProjectOf(ctx).ID, UserID: alice, Typed: "alice@example.com", Language: "hi",
			Fields: map[string]string{"expires_in": "3600", "redirect": passwordsPage},
		}, mails[0].about)
		assert.NotContains(t, w.written(), token)

		links := w.links(ctx, t, alice)
		require.Len(t, links, 1)
		assert.Equal(t, store.PasswordResetToken{
			ID: links[0].ID, ProjectID: identity.ProjectOf(ctx).ID, TokenHash: resetDigest(token), UserID: alice,
			Address: "alice@example.com", ExpiresAtMs: passwordsStart + passwordsHour, CreatedAtMs: passwordsStart,
		}, links[0])
		assert.NotEqual(t, token, links[0].TokenHash)
	})
	t.Run("two links are not alike", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		w.person(ctx, t, passwordsFirst, passwordsAddress("alice@example.com"))
		first, second := w.asks(ctx, t, Reset{Email: "alice@example.com"}), w.asks(ctx, t, Reset{Email: "alice@example.com"})
		assert.NotEqual(t, first, second)
	})
	t.Run("an admin asked", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		_, err := send(ctx, t, w, to, Reset{}, "the admin's account")
		require.NoError(t, err)
		mails := w.mails(tellReset)
		require.Len(t, mails, 1)
		assert.Equal(t, map[string]string{"expires_in": "3600", "asked": resetAskedByAdmin}, mails[0].about.Fields,
			"the message says that one did, and not which")
	})
	t.Run("no page of the project", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		project := identity.ProjectOf(ctx)
		project.Look.LinkBase = ""
		alice, err := send(identity.WithProject(ctx, project), t, w, to, Reset{}, "")
		passwordsRefused(t, err, connect.CodeFailedPrecondition, refusal.PasswordResetOff)
		assert.Empty(t, w.links(ctx, t, alice))
		assert.Empty(t, w.mails(tellReset))
	})
	t.Run("the project mails none", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		w.policy.ResetMs = 0
		_, err := send(ctx, t, w, to, Reset{}, "")
		passwordsRefused(t, err, connect.CodeFailedPrecondition, refusal.PasswordResetOff)
	})
	t.Run("only a digest of the address is known", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice, err := send(ctx, t, w, identity.Name{Kind: identity.KindEmail, Value: passwordsDigest(2, "alice@example.com")}, Reset{}, "")
		passwordsRefused(t, err, connect.CodeFailedPrecondition, refusal.AccountNoAddress)
		assert.Empty(t, w.links(ctx, t, alice))
	})
	t.Run("the mail fails", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		w.down["now"] = true
		alice, err := send(ctx, t, w, to, Reset{}, "")
		require.NoError(t, err)
		links := w.links(ctx, t, alice)
		require.Len(t, links, 1)

		line := w.resetLine(t)
		assert.Equal(t, "reset_not_sent", line.Message)
		assert.Equal(t, zap.WarnLevel, line.Level)
		assert.Equal(t, alice, line.ContextMap()["user_id"])
		assert.Equal(t, links[0].ID, line.ContextMap()["reset_id"])
		assert.NotContains(t, w.logged(), "@", "no address is in a log line")
	})
	t.Run("nothing is mailed where nothing was kept", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice := w.person(ctx, t, passwordsFirst, passwordsAddress("alice@example.com"))
		u, undone := w.user(ctx, t, alice), errors.New("undone")
		require.ErrorIs(t, w.db.InTx(ctx, func(ctx context.Context) error {
			if err := w.sendReset(ctx, u, to, Reset{}, ""); err != nil {
				return err
			}
			return undone
		}), undone)
		assert.Empty(t, w.mails(tellReset))
		assert.Empty(t, w.links(ctx, t, alice))
	})
}

func TestConfirmPasswordReset(t *testing.T) {
	t.Parallel()

	t.Run("the new one signs in, and every session is out", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice := w.person(ctx, t, passwordsFirst, passwordsAddress("alice@example.com"))
		w.open[alice] = 2
		token := w.asks(ctx, t, Reset{Email: "alice@example.com"})
		require.NoError(t, w.ConfirmPasswordReset(ctx, token, passwordsNext))

		assert.True(t, w.opensWith(ctx, t, alice, passwordsNext))
		assert.False(t, w.opensWith(ctx, t, alice, passwordsFirst))
		assert.Equal(t, []passwordsEnded{{
			projectID: identity.ProjectOf(ctx).ID, userID: alice,
			end: identity.End{Why: whyPasswordChanged, By: alice}, sessions: 2,
		}}, w.ended)
		assert.Empty(t, w.opened, "the page asks for the new password")
		assert.Equal(t, []string{"alice@example.com"}, w.voided, "what the old one proved and nobody used is worth nothing")
		assert.Empty(t, w.marked(ctx, t, alice))
		assert.Len(t, w.mails(tellWayAdded), 1)
		lines := w.audited(auditPasswordReset, alice)
		require.Len(t, lines, 2)
		assert.JSONEq(t, `{"step":"confirmed","sessions_revoked":2}`, string(lines[1].Details))
		assert.NotContains(t, w.written(), token)
		assert.NotContains(t, w.written(), passwordsNext)
	})
	t.Run("the first password of an account", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice := w.person(ctx, t, "", passwordsAddress("alice@example.com"))
		require.NoError(t, w.ConfirmPasswordReset(ctx, w.asks(ctx, t, Reset{Email: "alice@example.com"}), passwordsNext))
		assert.True(t, w.opensWith(ctx, t, alice, passwordsNext))
	})
	t.Run("a lock is lifted", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice := w.person(ctx, t, passwordsFirst, passwordsAddress("alice@example.com"))
		w.lock(ctx, t, alice)
		require.NoError(t, w.ConfirmPasswordReset(ctx, w.asks(ctx, t, Reset{Email: "alice@example.com"}), passwordsNext))
		assert.True(t, w.opensWith(ctx, t, alice, passwordsNext))
	})
	t.Run("through a company's address it is the company's", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		acme := w.company(ctx, t, "acme.example", 0)
		alice := w.person(ctx, t, "", passwordsAddress("alice@acme.example"))
		require.NoError(t, w.ConfirmPasswordReset(ctx, w.asks(ctx, t, Reset{Email: "alice@acme.example"}), passwordsNext))
		assert.Equal(t, acme, w.marked(ctx, t, alice))
		assert.True(t, w.opensWith(ctx, t, alice, passwordsNext))
	})
	t.Run("twice", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice := w.person(ctx, t, passwordsFirst, passwordsAddress("alice@example.com"))
		token := w.asks(ctx, t, Reset{Email: "alice@example.com"})
		require.NoError(t, w.ConfirmPasswordReset(ctx, token, passwordsNext))
		err := w.ConfirmPasswordReset(ctx, token, "Green Lantern 90!")
		passwordsRefused(t, err, connect.CodeUnauthenticated, refusal.PasswordResetInvalid)
		assert.True(t, w.opensWith(ctx, t, alice, passwordsNext))
	})
	t.Run("two at once and one sets it", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice := w.person(ctx, t, passwordsFirst, passwordsAddress("alice@example.com"))
		token := w.asks(ctx, t, Reset{Email: "alice@example.com"})
		wanted := []string{passwordsNext, "Green Lantern 90!"}
		told := passwordsAtOnce(2, func(caller int) error { return w.ConfirmPasswordReset(ctx, token, wanted[caller]) })
		won := 0
		if told[0] != nil {
			won = 1
		}
		require.NoError(t, told[won])
		passwordsRefused(t, told[1-won], connect.CodeUnauthenticated, refusal.PasswordResetInvalid)
		assert.True(t, w.opensWith(ctx, t, alice, wanted[won]))
		assert.False(t, w.opensWith(ctx, t, alice, wanted[1-won]))
		assert.Len(t, w.audited(auditPasswordReset, alice), 2, "it was asked for once and set once")
	})
	t.Run("where something fails the link still works", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice := w.person(ctx, t, passwordsFirst, passwordsAddress("alice@example.com"))
		token := w.asks(ctx, t, Reset{Email: "alice@example.com"})
		w.down["ending"] = true
		require.ErrorIs(t, w.ConfirmPasswordReset(ctx, token, passwordsNext), errPasswordsDown)
		assert.True(t, w.opensWith(ctx, t, alice, passwordsFirst))
		assert.False(t, w.spent(ctx, t, alice))

		w.down["ending"] = false
		require.NoError(t, w.ConfirmPasswordReset(ctx, token, passwordsNext))
		assert.True(t, w.opensWith(ctx, t, alice, passwordsNext))
	})
}

func TestConfirmPasswordResetIsRefused(t *testing.T) {
	t.Parallel()

	t.Run("nothing to go by", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		passwordsRefused(t, w.ConfirmPasswordReset(ctx, "", passwordsNext), connect.CodeInvalidArgument, refusal.PasswordResetInvalid)
		passwordsRefused(t, w.ConfirmPasswordReset(ctx, "a token", ""), connect.CodeInvalidArgument, refusal.PasswordMissing)
	})
	t.Run("unknown", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		err := w.ConfirmPasswordReset(ctx, "never made", passwordsNext)
		passwordsRefused(t, err, connect.CodeUnauthenticated, refusal.PasswordResetInvalid)
		assert.NotContains(t, err.Error(), "never made")
	})
	t.Run("used", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice := w.person(ctx, t, passwordsFirst, passwordsAddress("alice@example.com"))
		older, newer := w.asks(ctx, t, Reset{Email: "alice@example.com"}), w.asks(ctx, t, Reset{Email: "alice@example.com"})
		require.NoError(t, w.ConfirmPasswordReset(ctx, newer, passwordsNext))
		for _, token := range []string{newer, older} {
			err := w.ConfirmPasswordReset(ctx, token, "Green Lantern 90!")
			passwordsRefused(t, err, connect.CodeUnauthenticated, refusal.PasswordResetInvalid)
		}
		assert.True(t, w.opensWith(ctx, t, alice, passwordsNext))
	})
	t.Run("another project's", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		w.person(ctx, t, passwordsFirst, passwordsAddress("alice@example.com"))
		token := w.asks(ctx, t, Reset{Email: "alice@example.com"})
		err := w.ConfirmPasswordReset(storetest.Project(t, w.db), token, passwordsNext)
		passwordsRefused(t, err, connect.CodeUnauthenticated, refusal.PasswordResetInvalid)
		require.NoError(t, w.ConfirmPasswordReset(ctx, token, passwordsNext))
	})
	t.Run("too old, to the millisecond", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice := w.person(ctx, t, passwordsFirst, passwordsAddress("alice@example.com"))
		token := w.asks(ctx, t, Reset{Email: "alice@example.com"})
		w.clock.Store(passwordsStart + passwordsHour)
		err := w.ConfirmPasswordReset(ctx, token, passwordsNext)
		passwordsRefused(t, err, connect.CodeUnauthenticated, refusal.PasswordResetExpired)
		assert.True(t, w.opensWith(ctx, t, alice, passwordsFirst))

		w.clock.Store(passwordsStart + passwordsHour - 1)
		require.NoError(t, w.ConfirmPasswordReset(ctx, token, passwordsNext))
	})
	t.Run("too weak spends nothing", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice := w.person(ctx, t, passwordsFirst, passwordsAddress("alice@example.com"))
		token := w.asks(ctx, t, Reset{Email: "alice@example.com"})
		good, none := w.ConfirmPasswordReset(ctx, token, "weak"), w.ConfirmPasswordReset(ctx, "never made", "weak")
		passwordsRefused(t, good, connect.CodeInvalidArgument, refusal.PasswordTooWeak)
		assert.Equal(t, none, good, "it does not say whether the link is good")
		assert.False(t, w.spent(ctx, t, alice))
		require.NoError(t, w.ConfirmPasswordReset(ctx, token, passwordsNext))
	})
	t.Run("too short for the company spends nothing", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		w.company(ctx, t, "acme.example", int32(len(passwordsNext))+1)
		alice := w.person(ctx, t, "", passwordsAddress("alice@acme.example"))
		token := w.asks(ctx, t, Reset{Email: "alice@acme.example"})
		err := w.ConfirmPasswordReset(ctx, token, passwordsNext)
		passwordsRefused(t, err, connect.CodeInvalidArgument, refusal.PasswordTooWeak)
		assert.False(t, w.spent(ctx, t, alice))
		require.NoError(t, w.ConfirmPasswordReset(ctx, token, passwordsNext+"!"))
	})

	// Whoever reads the mailbox now lost the right to set the password since the link was mailed.
	const own, work = "alice@example.com", "alice@acme.example"
	phone := identity.Identifier{Kind: identity.KindPhone, Value: "+15550100"}
	for name, c := range map[string]struct {
		address string
		names   []identity.Identifier
		since   func(ctx context.Context, t *testing.T, w *passwordsWorld, alice string)
	}{
		"the address was removed": {
			own,
			[]identity.Identifier{passwordsAddress(own), phone},
			func(ctx context.Context, t *testing.T, w *passwordsWorld, alice string) {
				t.Helper()
				w.endName(ctx, t, alice, "", "")
			},
		},
		"the address was taken back": {
			work,
			[]identity.Identifier{passwordsAddress(work)},
			func(ctx context.Context, t *testing.T, w *passwordsWorld, alice string) {
				t.Helper()
				w.endName(ctx, t, alice, "removed", w.company(ctx, t, "acme.example", 0))
			},
		},
		"the address came under a company": {
			work,
			[]identity.Identifier{passwordsAddress(work), phone},
			func(ctx context.Context, t *testing.T, w *passwordsWorld, _ string) {
				t.Helper()
				w.company(ctx, t, "acme.example", 0)
			},
		},
		"somebody else has the address": {
			own,
			[]identity.Identifier{passwordsAddress(own)},
			func(ctx context.Context, t *testing.T, w *passwordsWorld, alice string) {
				t.Helper()
				w.endName(ctx, t, alice, "", "")
				w.person(ctx, t, "", passwordsAddress(own))
			},
		},
		"the mailbox opens with this login since then": {
			own,
			[]identity.Identifier{passwordsAddress(own)},
			func(ctx context.Context, t *testing.T, w *passwordsWorld, _ string) {
				t.Helper()
				_, domain, _ := strings.Cut(own, "@")
				w.company(ctx, t, domain, 0)
				_, err := w.db.Exec(ctx, `UPDATE domains SET mailboxes_here = TRUE, mailboxes_said_by = $3 WHERE project_id = $1 AND domain = $2`,
					identity.ProjectOf(ctx).ID, domain, identity.MailboxesByTenant)
				require.NoError(t, err)
			},
		},
		"the account is switched off": {
			own,
			[]identity.Identifier{passwordsAddress(own)},
			func(ctx context.Context, t *testing.T, w *passwordsWorld, alice string) {
				t.Helper()
				_, err := w.d.Users.SetStatus(ctx, alice, identity.StatusActive, identity.StatusDeactivated, 1)
				require.NoError(t, err)
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newPasswordsWorld(t)
			alice := w.person(ctx, t, passwordsFirst, c.names...)
			token := w.asks(ctx, t, Reset{Email: c.address})
			require.NotEmpty(t, token)
			hash := w.user(ctx, t, alice).PasswordHash
			c.since(ctx, t, w, alice)

			err := w.ConfirmPasswordReset(ctx, token, passwordsNext)
			passwordsRefused(t, err, connect.CodeUnauthenticated, refusal.PasswordResetInvalid)
			assert.Equal(t, hash, w.user(ctx, t, alice).PasswordHash)
			assert.Empty(t, w.ended)
			assert.True(t, w.spent(ctx, t, alice), "it does not come back with the address")
		})
	}
	t.Run("the account is gone", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice := w.person(ctx, t, passwordsFirst, passwordsAddress(own))
		token := w.asks(ctx, t, Reset{Email: own})
		gone, err := w.d.Users.Delete(ctx, alice, "")
		require.NoError(t, err)
		require.True(t, gone)
		err = w.ConfirmPasswordReset(ctx, token, passwordsNext)
		passwordsRefused(t, err, connect.CodeUnauthenticated, refusal.PasswordResetInvalid)
	})
}

func TestSweepResets(t *testing.T) {
	t.Parallel()

	t.Run("a day after they ended", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice := w.person(ctx, t, "")
		day := 24 * passwordsHour
		for digest, endsAtMs := range map[string]int64{
			"old": passwordsStart - day - 1, "a day ago": passwordsStart - day, "an hour ago": passwordsStart - passwordsHour,
			"open": passwordsStart + passwordsHour,
		} {
			require.NoError(t, w.d.Resets.Insert(ctx, store.PasswordResetToken{
				ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TokenHash: digest, UserID: alice,
				Address: "alice@example.com", ExpiresAtMs: endsAtMs, CreatedAtMs: 1,
			}))
		}
		deleted, err := w.SweepResets(ctx)
		require.NoError(t, err)
		assert.Equal(t, 1, deleted)
		var left []string
		for _, link := range w.links(ctx, t, alice) {
			left = append(left, link.TokenHash)
		}
		assert.ElementsMatch(t, []string{"a day ago", "an hour ago", "open"}, left)

		deleted, err = w.SweepResets(ctx)
		require.NoError(t, err)
		assert.Zero(t, deleted, "there is none left")
	})
	t.Run("more than one page", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		w, ctx := newPasswordsWorld(t, cut.Into)
		alice := w.person(ctx, t, "")
		const many = 2*resetsAtOnce + 1
		_, err := w.db.Exec(ctx, `
			INSERT INTO password_reset_tokens (id, project_id, token_hash, user_id, email, expires_at_ms, created_at_ms)
			SELECT $2::text || '-' || n, $1::text, n::text, $2::text, 'alice@example.com', 2, 1 FROM generate_series(1, $3::int) AS n`,
			identity.ProjectOf(ctx).ID, alice, many)
		require.NoError(t, err)

		pages := 0
		cut.When(func(sql string) storetest.Fate {
			if !strings.Contains(sql, "DELETE FROM password_reset_tokens") {
				return storetest.Answered
			}
			if pages++; pages == 2 {
				return storetest.Lost
			}
			return storetest.Answered
		})
		deleted, err := w.SweepResets(ctx)
		passwordsFault(t, err)
		assert.Equal(t, resetsAtOnce, deleted, "it says what it did before it could not go on")

		cut.When(nil)
		deleted, err = w.SweepResets(ctx)
		require.NoError(t, err)
		assert.Equal(t, many-resetsAtOnce, deleted)
		assert.Empty(t, w.links(ctx, t, alice))
	})
}
