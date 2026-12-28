package apppassword

import (
	"context"
	"encoding/hex"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/passwords"
)

func TestCreate(t *testing.T) {
	t.Parallel()

	t.Run("for an address", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		alice := w.alice(ctx, t)

		made, secret, err := w.Create(mailBy(ctx, alice.ID), Wanted{
			Name: "  Phone ", IdentifierID: alice.AddressID, Resource: mailResource,
		})
		require.NoError(t, err)
		assert.Equal(t, "alice@acme.example", made.Address)
		assert.True(t, looksMade(secret))

		want := identity.AppPassword{
			ID: made.ID, ProjectID: identity.ProjectOf(ctx).ID, UserID: alice.ID, IdentifierID: alice.AddressID,
			Name: "Phone", Resource: mailResource, SecretSHA256: digestOf(secret), CreatedAtMs: mailNow,
		}
		assert.Equal(t, want, made.AppPassword)
		assert.Equal(t, map[string]identity.AppPassword{made.ID: want}, w.rows(ctx, t), "the table has the digest alone")
	})

	t.Run("the line at the company and the message", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		alice := w.alice(ctx, t)
		made, secret := w.makes(ctx, t, alice.ID, alice.AddressID)

		lines := w.lines(ctx, t, "app_password_made")
		assert.Equal(t, []string{mailLine(alice.TenantID, made.AppPassword)}, lines)
		assert.NotContains(t, lines[0], secret)
		assert.NotContains(t, lines[0], made.Name)
		assert.Equal(t, []string{"way_added"}, w.teller.kinds)
		assert.Equal(t, []identity.Told{{
			ProjectID: identity.ProjectOf(ctx).ID, UserID: alice.ID, EventID: made.ID,
			Fields: map[string]string{"what": "app_password"},
		}}, w.teller.told)
	})

	t.Run("for the issued address", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		alice := w.person(ctx, t, "alice")
		w.issued(ctx, t, alice, "alice@accounts.example.com")
		made, _ := w.makes(ctx, t, alice, "")
		assert.Equal(t, "alice@accounts.example.com", made.Address)
		assert.Empty(t, made.IdentifierID)
		assert.Equal(t, []string{mailLine("", made.AppPassword)}, w.lines(ctx, t, "app_password_made"))
	})

	t.Run("the same name twice makes two", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		alice := w.alice(ctx, t)
		first, one := w.makes(ctx, t, alice.ID, alice.AddressID)
		second, other := w.makes(ctx, t, alice.ID, alice.AddressID)
		assert.NotEqual(t, first.ID, second.ID)
		assert.NotEqual(t, one, other)
		assert.Len(t, w.rows(ctx, t), 2)
	})
}

// has gives an account n app passwords that work.
func (w *mailWorld) has(ctx context.Context, t *testing.T, who mailHuman, n int) {
	t.Helper()
	w.does(ctx, t, `
		INSERT INTO app_passwords (id, project_id, user_id, identifier_id, name, resource, secret_sha256, created_at_ms)
		SELECT $2::text || '-' || n, $1, $2, $3, 'One of many', 'mail', sha256(n::text::bytea), 1 FROM generate_series(1, $4::bigint) AS n`,
		identity.ProjectOf(ctx).ID, who.ID, who.AddressID, n)
}

func TestCreateRefuses(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		off    bool
		change func(*Wanted)
		code   connect.Code
		reason refusal.Reason
	}{
		"off in the project": {
			off: true, code: connect.CodeFailedPrecondition, reason: refusal.AppPasswordsOff,
		},
		"no name": {
			change: func(w *Wanted) { w.Name = " " }, code: connect.CodeInvalidArgument, reason: refusal.AppPasswordNameInvalid,
		},
		"a name that is too long": {
			change: func(w *Wanted) { w.Name = strings.Repeat("a", 101) },
			code:   connect.CodeInvalidArgument, reason: refusal.AppPasswordNameInvalid,
		},
		"a name on two lines": {
			change: func(w *Wanted) { w.Name = "My\nphone" }, code: connect.CodeInvalidArgument, reason: refusal.AppPasswordNameInvalid,
		},
		"a name that is no text": {
			change: func(w *Wanted) { w.Name = "\xff" }, code: connect.CodeInvalidArgument, reason: refusal.AppPasswordNameInvalid,
		},
		"an unknown resource": {
			change: func(w *Wanted) { w.Resource = "files" },
			code:   connect.CodeInvalidArgument, reason: refusal.AppPasswordResourceUnknown,
		},
		"an empty resource": {
			change: func(w *Wanted) { w.Resource = "" },
			code:   connect.CodeInvalidArgument, reason: refusal.AppPasswordResourceUnknown,
		},
		"an address that is not theirs": {
			change: func(w *Wanted) { w.IdentifierID = "nowhere" },
			code:   connect.CodeNotFound, reason: refusal.AppPasswordAddressNotYours,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newMailWorld(t)
			alice := w.alice(ctx, t)
			want := Wanted{Name: "Phone", IdentifierID: alice.AddressID, Resource: mailResource}
			if tc.change != nil {
				tc.change(&want)
			}
			ctx = mailWays(ctx, func(ways *identity.ProjectWays) { ways.AppPasswords = !tc.off })

			made, secret, err := w.Create(mailBy(ctx, alice.ID), want)
			mailRefused(t, err, tc.code, tc.reason)
			assert.Empty(t, secret)
			assert.Empty(t, made)
			w.wroteNothing(ctx, t)
		})
	}

	t.Run("the hundredth is made and the next is not", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		alice := w.alice(ctx, t)
		w.has(ctx, t, alice, mostLive-1)
		w.makes(ctx, t, alice.ID, alice.AddressID)

		_, _, err := w.Create(mailBy(ctx, alice.ID), Wanted{Name: "Laptop", IdentifierID: alice.AddressID, Resource: mailResource})
		mailRefused(t, err, connect.CodeResourceExhausted, refusal.AppPasswordTooMany)
		assert.Len(t, w.rows(ctx, t), mostLive)

		require.NoError(t, w.Revoke(mailBy(ctx, alice.ID), alice.ID+"-1"))
		w.makes(ctx, t, alice.ID, alice.AddressID)
	})

	t.Run("an account that was closed while it was asked", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t, mailConns)
		alice := w.alice(ctx, t)
		err := w.meanwhile(ctx, t, func(ctx context.Context) error {
			w.status(ctx, t, alice.ID, identity.StatusDeactivated)
			return nil
		}, w.create(ctx, alice))
		mailRefused(t, err, connect.CodeFailedPrecondition, refusal.AccountNotActive)
		w.wroteNothing(ctx, t)
	})

	t.Run("an account that is gone", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		err := w.create(ctx, mailHuman{ID: "nobody"})()
		mailRefused(t, err, connect.CodeFailedPrecondition, refusal.AccountNotActive)
	})

	t.Run("without its audit line it is not made", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		alice := w.alice(ctx, t)
		w.events.fault = errMailFault
		require.ErrorIs(t, w.create(ctx, alice)(), errMailFault)
		w.wroteNothing(ctx, t)
	})
}

// wroteNothing asserts that there is no app password, no line of one and no message.
func (w *mailWorld) wroteNothing(ctx context.Context, t *testing.T) {
	t.Helper()
	assert.Empty(t, w.rows(ctx, t))
	assert.Empty(t, w.lines(ctx, t, "app_password_made"))
	assert.Empty(t, w.teller.told)
}

// create is a call that makes an app password for somebody's address.
func (w *mailWorld) create(ctx context.Context, who mailHuman) func() error {
	return func() error {
		_, _, err := w.Create(mailBy(ctx, who.ID), Wanted{Name: "Laptop", IdentifierID: who.AddressID, Resource: mailResource})
		return err
	}
}

func TestCreateBesideOthers(t *testing.T) {
	t.Parallel()

	t.Run("the address taken back at the same moment", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t, mailConns)
		alice := w.alice(ctx, t)
		err := w.meanwhile(ctx, t, func(ctx context.Context) error {
			if _, err := w.d.Users.Lock(ctx, alice.ID); err != nil {
				return err
			}
			if _, err := w.d.Identifiers.End(ctx, []string{alice.AddressID}, "address", alice.TenantID, mailNow); err != nil {
				return err
			}
			_, err := w.End(ctx, alice.AddressID)
			return err
		}, w.create(ctx, alice))
		mailRefused(t, err, connect.CodeNotFound, refusal.AppPasswordAddressNotYours)
		w.wroteNothing(ctx, t)
	})

	t.Run("the rule turned off at the same moment ends it or refuses it", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t, mailConns)
		alice := w.alice(ctx, t)
		calls := []func() error{w.create(ctx, alice), func() error {
			return w.db.InTx(ctx, func(ctx context.Context) error {
				if _, err := w.rules.Hold(ctx, alice.TenantID); err != nil {
					return err
				}
				_, err := w.db.Exec(ctx, `UPDATE tenant_rules SET app_passwords_allowed = false WHERE project_id = $1 AND tenant_id = $2`,
					identity.ProjectOf(ctx).ID, alice.TenantID)
				if err != nil {
					return err
				}
				_, err = w.EndIn(ctx, alice.TenantID)
				return err
			})
		}}
		errs := mailAtOnce(len(calls), func(n int) error { return calls[n]() })
		require.NoError(t, errs[1])
		if errs[0] != nil {
			mailRefused(t, errs[0], connect.CodeFailedPrecondition, refusal.AppPasswordNotAllowedThere)
			w.wroteNothing(ctx, t)
			return
		}
		for _, row := range w.rows(ctx, t) {
			assert.NotZero(t, row.EndedAtMs)
		}
	})

	t.Run("the company suspended at the same moment", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t, mailConns)
		alice := w.alice(ctx, t)
		err := w.meanwhile(ctx, t, func(ctx context.Context) error {
			if _, err := w.d.Tenants.Lock(ctx, alice.TenantID); err != nil {
				return err
			}
			w.suspend(ctx, t, alice.TenantID)
			_, err := w.EndIn(ctx, alice.TenantID)
			return err
		}, w.create(ctx, alice))
		mailRefused(t, err, connect.CodeFailedPrecondition, refusal.AppPasswordNotAllowedThere)
		w.wroteNothing(ctx, t)
	})

	t.Run("a merge at the same moment", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t, mailConns)
		alice, bob := w.alice(ctx, t), w.person(ctx, t, "bob")
		err := w.meanwhile(ctx, t, func(ctx context.Context) error {
			if _, err := w.d.Users.Lock(ctx, alice.ID, bob); err != nil {
				return err
			}
			return w.d.Users.SetMerged(ctx, alice.ID, bob, mailNow)
		}, w.create(ctx, alice))
		mailRefused(t, err, connect.CodeFailedPrecondition, refusal.AccountNotActive)
		w.wroteNothing(ctx, t)
	})

	t.Run("two at once at the last place under the limit", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t, mailConns)
		alice := w.alice(ctx, t)
		w.has(ctx, t, alice, mostLive-1)
		create := w.create(ctx, alice)
		var refused []error
		for _, err := range mailAtOnce(2, func(int) error { return create() }) {
			if err != nil {
				refused = append(refused, err)
			}
		}
		require.Len(t, refused, 1)
		mailRefused(t, refused[0], connect.CodeResourceExhausted, refusal.AppPasswordTooMany)
		assert.Len(t, w.rows(ctx, t), mostLive)
	})
}

func TestAddressFor(t *testing.T) {
	t.Parallel()

	// at gives Alice an address at a company that allows app passwords or not, with a place in a status, or none.
	at := func(allowed bool, status string) func(ctx context.Context, t *testing.T, w *mailWorld, alice string) string {
		return func(ctx context.Context, t *testing.T, w *mailWorld, alice string) string {
			t.Helper()
			acme := w.company(ctx, t, "acme", "acme.example", allowed)
			id := w.address(ctx, t, alice, "alice@acme.example")
			if status != "" {
				w.place(ctx, t, acme, alice, id, status)
			}
			return id
		}
	}
	// byWordOf gives Alice an address at a company that nobody proved, by the word of another or the same one.
	byWordOf := func(whose func(acme string) string) func(ctx context.Context, t *testing.T, w *mailWorld, alice string) string {
		return func(ctx context.Context, t *testing.T, w *mailWorld, alice string) string {
			t.Helper()
			acme := w.company(ctx, t, "acme", "acme.example", true)
			id := w.address(ctx, t, alice, "alice@acme.example", func(i *identity.Identifier) {
				i.ProvedAtMs, i.OfferedByTenantID = 0, whose(acme)
			})
			w.place(ctx, t, acme, alice, id, identity.PlaceActive)
			return id
		}
	}
	// own gives Alice an address on nobody's domain that differs from a proved one by change.
	own := func(change func(*identity.Identifier)) func(ctx context.Context, t *testing.T, w *mailWorld, alice string) string {
		return func(ctx context.Context, t *testing.T, w *mailWorld, alice string) string {
			t.Helper()
			return w.address(ctx, t, alice, "alice@example.com", change)
		}
	}
	plain := func(*identity.Identifier) {}

	for name, tc := range map[string]struct {
		given   func(ctx context.Context, t *testing.T, w *mailWorld, alice string) string
		address string
		atAcme  bool
		code    connect.Code
		reason  refusal.Reason
	}{
		"the issued one": {
			given: func(ctx context.Context, t *testing.T, w *mailWorld, alice string) string {
				t.Helper()
				w.issued(ctx, t, alice, "alice@accounts.example.com")
				return ""
			},
			address: "alice@accounts.example.com",
		},
		"none issued": {
			given: func(context.Context, *testing.T, *mailWorld, string) string { return "" },
			code:  connect.CodeFailedPrecondition, reason: refusal.AppPasswordNoIssuedAddress,
		},
		"own": {given: own(plain), address: "alice@example.com"},
		"another's": {
			given: func(ctx context.Context, t *testing.T, w *mailWorld, _ string) string {
				t.Helper()
				return w.address(ctx, t, w.person(ctx, t, "bob"), "bob@example.com")
			},
			code: connect.CodeNotFound, reason: refusal.AppPasswordAddressNotYours,
		},
		"none of that id": {
			given: func(context.Context, *testing.T, *mailWorld, string) string { return "nowhere" },
			code:  connect.CodeNotFound, reason: refusal.AppPasswordAddressNotYours,
		},
		"a phone": {
			given: own(func(i *identity.Identifier) {
				i.Kind, i.Value, i.Address, i.Domain = identity.KindPhone, "+15550100", "", ""
			}),
			code: connect.CodeNotFound, reason: refusal.AppPasswordAddressNotYours,
		},
		"claimed": {
			given: own(func(i *identity.Identifier) { i.State, i.ProvedAtMs = identity.IdentifierUnproved, 0 }),
			code:  connect.CodeFailedPrecondition, reason: refusal.AppPasswordAddressNotReady,
		},
		"active and never proved": {
			given: own(func(i *identity.Identifier) { i.ProvedAtMs = 0 }),
			code:  connect.CodeFailedPrecondition, reason: refusal.AppPasswordAddressNotReady,
		},
		"suspended": {
			given: own(func(i *identity.Identifier) { i.State = identity.IdentifierSuspended }),
			code:  connect.CodeFailedPrecondition, reason: refusal.AppPasswordAddressNotReady,
		},
		"for recovery": {
			given: own(func(i *identity.Identifier) { i.Use = identity.ForRecovery }),
			code:  connect.CodeFailedPrecondition, reason: refusal.AppPasswordAddressNotReady,
		},
		"on a company's domain that allows them": {
			given: at(true, identity.PlaceActive), address: "alice@acme.example", atAcme: true,
		},
		"given by the company and never proved": {
			given:   byWordOf(func(acme string) string { return acme }),
			address: "alice@acme.example", atAcme: true,
		},
		"given by a company that has the domain no more": {
			given: byWordOf(func(string) string { return "beta" }),
			code:  connect.CodeFailedPrecondition, reason: refusal.AppPasswordAddressNotReady,
		},
		"on a company's domain that does not": {
			given: at(false, identity.PlaceActive),
			code:  connect.CodeFailedPrecondition, reason: refusal.AppPasswordNotAllowedThere,
		},
		"on a company's domain by its default rule": {
			given: func(ctx context.Context, t *testing.T, w *mailWorld, alice string) string {
				t.Helper()
				acme := w.companyByDefault(ctx, t, "acme", "acme.example")
				id := w.address(ctx, t, alice, "alice@acme.example")
				w.place(ctx, t, acme, alice, id, identity.PlaceActive)
				return id
			},
			code: connect.CodeFailedPrecondition, reason: refusal.AppPasswordNotAllowedThere,
		},
		"on an alias": {
			given: func(ctx context.Context, t *testing.T, w *mailWorld, alice string) string {
				t.Helper()
				acme := w.company(ctx, t, "acme", "acme.example", true)
				w.domain(ctx, t, acme, "acme-mail.example", "acme.example")
				id := w.address(ctx, t, alice, "alice@acme-mail.example", func(i *identity.Identifier) { i.Value = "alice@acme.example" })
				w.place(ctx, t, acme, alice, id, identity.PlaceActive)
				return id
			},
			address: "alice@acme-mail.example", atAcme: true,
		},
		"a suspended company": {
			given: func(ctx context.Context, t *testing.T, w *mailWorld, alice string) string {
				t.Helper()
				id := at(true, identity.PlaceActive)(ctx, t, w, alice)
				w.suspend(ctx, t, mailID(ctx, "acme"))
				return id
			},
			code: connect.CodeFailedPrecondition, reason: refusal.AppPasswordNotAllowedThere,
		},
		"a suspended place": {
			given: at(true, identity.PlaceSuspended),
			code:  connect.CodeFailedPrecondition, reason: refusal.AppPasswordNotAllowedThere,
		},
		"no place": {
			given: at(true, ""),
			code:  connect.CodeFailedPrecondition, reason: refusal.AppPasswordNotAllowedThere,
		},
		"a place that is over at this moment": {
			given: func(ctx context.Context, t *testing.T, w *mailWorld, alice string) string {
				t.Helper()
				id := at(true, identity.PlaceActive)(ctx, t, w, alice)
				w.placeEnds(ctx, t, mailID(ctx, "acme"), alice, mailNow)
				return id
			},
			code: connect.CodeFailedPrecondition, reason: refusal.AppPasswordNotAllowedThere,
		},
		"a place that ends later": {
			given: func(ctx context.Context, t *testing.T, w *mailWorld, alice string) string {
				t.Helper()
				id := at(true, identity.PlaceActive)(ctx, t, w, alice)
				w.placeEnds(ctx, t, mailID(ctx, "acme"), alice, mailNow+1)
				return id
			},
			address: "alice@acme.example", atAcme: true,
		},
		"an address kept as a digest": {
			given: func(ctx context.Context, t *testing.T, w *mailWorld, alice string) string {
				t.Helper()
				acme := w.company(ctx, t, "acme", "acme.example", true)
				id := w.address(ctx, t, alice, "alice@acme.example", func(i *identity.Identifier) {
					i.Value, i.Address, i.ValueKeyVersion = mailDigest(i.Value, "2"), "", 2
				})
				w.place(ctx, t, acme, alice, id, identity.PlaceActive)
				return id
			},
			address: "", atAcme: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newMailWorld(t)
			alice := w.person(ctx, t, "alice")
			id := tc.given(ctx, t, w, alice)

			var address, tenantID string
			err := w.db.InTx(ctx, func(ctx context.Context) error {
				u, err := w.hold(ctx, alice)
				require.NoError(t, err)
				require.NotNil(t, u)
				address, tenantID, err = w.addressFor(ctx, *u, id)
				return err
			})
			if tc.reason != "" {
				mailRefused(t, err, tc.code, tc.reason)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.address, address)
			want := ""
			if tc.atAcme {
				want = mailID(ctx, "acme")
			}
			assert.Equal(t, want, tenantID)
		})
	}
}

func TestCleanName(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		given, want string
		refused     bool
	}{
		"plain":                       {given: "Phone", want: "Phone"},
		"space around":                {given: " \tMy phone\n ", want: "My phone"},
		"100 runes of three bytes":    {given: strings.Repeat("名", 100), want: strings.Repeat("名", 100)},
		"101 runes of three bytes":    {given: strings.Repeat("名", 101), refused: true},
		"empty":                       {given: "", refused: true},
		"only space":                  {given: " \t\n", refused: true},
		"a line break":                {given: "My\nphone", refused: true},
		"another mark of control":     {given: "My\x00phone", refused: true},
		"broken UTF-8":                {given: "Phone \xc3", refused: true},
		"broken UTF-8 in the middle":  {given: "Ph\xffone", refused: true},
		"a hundred with space around": {given: " " + strings.Repeat("a", 100) + " ", want: strings.Repeat("a", 100)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := cleanName(tc.given)
			assert.Equal(t, tc.want, got)
			if tc.refused {
				mailRefused(t, err, connect.CodeInvalidArgument, refusal.AppPasswordNameInvalid)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestNewSecret(t *testing.T) {
	t.Parallel()
	secret, digest := newSecret()
	assert.Regexp(t, `^[a-z2-7]{32}$`, secret)
	assert.Equal(t, digestOf(secret), digest)
	assert.True(t, looksMade(secret))
	other, _ := newSecret()
	assert.NotEqual(t, secret, other)
}

func TestTyped(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ given, want string }{
		"plain":             {"abcd2345", "abcd2345"},
		"in groups of four": {"abcd 2345 efgh", "abcd2345efgh"},
		"with hyphens":      {"abcd-2345-efgh", "abcd2345efgh"},
		"in capitals":       {"ABCD 2345", "abcd2345"},
		"with space around": {" abcd2345 ", "abcd2345"},
		"empty":             {"", ""},
		"other marks stay":  {"ab_cd.23+45!", "ab_cd.23+45!"},
		"a tab stays":       {"ab\tcd", "ab\tcd"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, typed(tc.given))
		})
	}
}

func TestDigestOf(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", hex.EncodeToString(digestOf("abc")))
	assert.Len(t, digestOf(""), 32)
	assert.NotEqual(t, digestOf("abc"), digestOf("abd"))
}

func TestLooksMade(t *testing.T) {
	t.Parallel()
	secret, _ := newSecret()
	groups := make([]string, 0, len(secret)/4)
	for i := 0; i < len(secret); i += 4 {
		groups = append(groups, secret[i:i+4])
	}
	for name, tc := range map[string]struct {
		given string
		want  bool
	}{
		"one that was made":         {secret, true},
		"in groups":                 {strings.Join(groups, " "), true},
		"in groups and in capitals": {strings.ToUpper(strings.Join(groups, "-")), true},
		"31":                        {secret[:31], false},
		"33":                        {secret + "a", false},
		"with a 1":                  {secret[:31] + "1", false},
		"with an 8":                 {secret[:31] + "8", false},
		"with a letter of two bytes": {
			secret[:30] + "é", false,
		},
		"a sentence": {"correct horse battery staple", false},
		"empty":      {"", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, looksMade(tc.given))
		})
	}
}

func TestAppPasswordDummyHash(t *testing.T) {
	t.Parallel()
	hash := dummyHash()
	assert.Equal(t, hash, dummyHash(), "it is made once")
	for _, password := range []string{"", "password", hash, mailCompanyPassword} {
		assert.False(t, passwords.Verify(password, hash))
	}

	cost, err := bcrypt.Cost([]byte(hash))
	require.NoError(t, err)
	other, err := passwords.Hash(mailCompanyPassword)
	require.NoError(t, err)
	want, err := bcrypt.Cost([]byte(other))
	require.NoError(t, err)
	assert.Equal(t, want, cost)
}
