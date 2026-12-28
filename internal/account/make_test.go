package account

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// How a name goes in that somebody proved just now, and one that somebody only typed.
var (
	namesProved = placed{Use: identity.ForSignIn, State: identity.IdentifierActive, ProvedAtMs: profileStart}
	namesTyped  = placed{Use: identity.ForSignIn, State: identity.IdentifierUnproved}
)

// makes makes an account in a transaction of its own.
func (w *namesWorld) makes(ctx context.Context, n identity.NewAccount) (made *identity.User, err error) {
	err = w.db.InTx(ctx, func(ctx context.Context) error {
		made, err = w.s.Make(ctx, n)
		return err
	})
	return made, err
}

// adds gives an account one more name in a transaction of its own.
func (w *namesWorld) adds(ctx context.Context, userID string, n identity.Name, use string) (added identity.Identifier, err error) {
	err = w.db.InTx(ctx, func(ctx context.Context) error {
		added, err = w.s.Add(ctx, userID, n, use)
		return err
	})
	return added, err
}

// puts puts names into an account in a transaction of its own, with everybody locked who may lose one.
func (w *namesWorld) puts(ctx context.Context, userID string, names []identity.Name, how placed) (rows []identity.Identifier, err error) {
	err = w.db.InTx(ctx, func(ctx context.Context) error {
		if _, err := w.s.lockWith(ctx, userID, names...); err != nil {
			return err
		}
		rows, err = w.s.put(ctx, userID, names, how)
		return err
	})
	return rows, err
}

// offers has a company offer or give an address in a transaction of its own, with the account and the company locked.
func (w *namesWorld) offers(ctx context.Context, userID string, address identity.Name, tenantID string, atOnce, moves bool) (given *identity.Identifier, changed bool, err error) {
	err = w.db.InTx(ctx, func(ctx context.Context) error {
		if _, err := w.s.Lock(ctx, userID); err != nil {
			return err
		}
		if _, err := w.s.d.Companies.Lock(ctx, tenantID); err != nil {
			return err
		}
		given, changed, err = w.s.Offer(ctx, userID, address, tenantID, atOnce, moves)
		return err
	})
	return given, changed, err
}

// eventsAbout returns the events about an account, in the order they were written.
func (w *namesWorld) eventsAbout(userID string) []identity.Event {
	w.events.mu.Lock()
	defer w.events.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(w.events.written), func(e identity.Event) bool { return e.UserID != userID })
}

// linesAbout reads the lines of one type about an account from the audit list, the newest first.
func (w *namesWorld) linesAbout(ctx context.Context, t *testing.T, eventType, userID string) []identity.AuditEvent {
	t.Helper()
	return slices.DeleteFunc(w.lines(ctx, t, eventType), func(l identity.AuditEvent) bool { return l.Target != userID })
}

// holderOf returns whose a name is, or nothing.
func (w *namesWorld) holderOf(ctx context.Context, t *testing.T, n identity.Name) string {
	t.Helper()
	found, err := w.s.Holder(ctx, n)
	require.NoError(t, err)
	if found == nil {
		return ""
	}
	return found.UserID
}

// namesOffered makes a name one that a company offers, and that takes the place with it where moves is set.
func namesOffered(tenantID string, moves bool) func(*identity.Identifier) {
	return func(name *identity.Identifier) {
		name.State, name.ProvedAtMs = identity.IdentifierOffered, 0
		name.OfferedByTenantID, name.OfferMovesPlace = tenantID, moves
	}
}

func requireNamesHeld(t *testing.T, err error) {
	t.Helper()
	requireProfileRefusal(t, err, connect.CodeAlreadyExists, refusal.IdentifierHeld)
}

func TestMake(t *testing.T) {
	t.Parallel()
	w, ctx := newNamesWorld(t)
	projectID := identity.ProjectOf(ctx).ID
	acme := w.company(ctx, t, "Acme", "acme.example")

	t.Run("by a proved address", func(t *testing.T) {
		u, err := w.makes(ctx, identity.NewAccount{
			Names:        []identity.Name{w.email(ctx, t, "Alice+news@example.com")},
			Profile:      identity.Profile{Name: "Alice", PictureURL: "https://example.com/alice.png"},
			PasswordHash: "a hash", Language: "de", DateOfBirthMs: profileBorn(30), Market: "IN",
		})
		require.NoError(t, err)
		assert.Equal(t, w.account(ctx, t, u.ID), *u, "what is returned is what is in the tables")
		assert.Equal(t, identity.StatusActive, u.Status)
		assert.Equal(t, identity.UserKindHuman, u.Kind)
		assert.Equal(t, roleMember, u.Role)
		assert.Equal(t, "Alice", u.Name)
		assert.Equal(t, "https://example.com/alice.png", u.AvatarURL)
		assert.Equal(t, "a hash", u.PasswordHash)
		assert.Equal(t, profileBorn(30), u.DateOfBirthMs)
		assert.Equal(t, "IN", u.Market)
		assert.Equal(t, "alice+news@example.com", u.Email)
		assert.True(t, u.EmailVerified)
		assert.True(t, u.CreatedAt.Equal(time.UnixMilli(profileStart)))
		assert.True(t, u.UpdatedAt.Equal(time.UnixMilli(profileStart)))
		assert.Zero(t, u.SetUpAtMs)
		assert.False(t, u.IsAnonymous)
		assert.Empty(t, u.ManagedByTenantID)
		assert.Empty(t, u.AccountAddress, "the project issues none")

		names := w.names(ctx, t, u.ID)
		require.Len(t, names, 1)
		row := names["alice@example.com"]
		assert.Equal(t, identity.Identifier{
			ID: row.ID, ProjectID: projectID, UserID: u.ID, Kind: identity.KindEmail, Value: "alice@example.com",
			Address: "alice+news@example.com", Domain: "example.com", Use: identity.ForSignIn, IsMain: true,
			State: identity.IdentifierActive, AddedAtMs: profileStart, ProvedAtMs: profileStart, LastUsedAtMs: profileStart,
		}, row)

		assert.Empty(t, w.marksOf(ctx, t, u.ID), "the password is the person's own")
		language, err := w.languages.Of(ctx, u.ID)
		require.NoError(t, err)
		assert.Equal(t, "de", language)
		assert.Equal(t, []identity.Event{{Type: eventCreated, UserID: u.ID}}, w.eventsAbout(u.ID))
		lines := w.linesAbout(ctx, t, auditSignUp, u.ID)
		require.Len(t, lines, 1)
		assert.True(t, lines[0].Success)
		assert.JSONEq(t, `{"kinds":["email"]}`, string(lines[0].Details))
	})

	t.Run("by an address somebody only typed, with a password", func(t *testing.T) {
		u, err := w.makes(ctx, identity.NewAccount{
			Names: []identity.Name{w.email(ctx, t, "bob@acme.example")}, PasswordHash: "a hash", Unproved: true,
		})
		require.NoError(t, err)
		assert.Equal(t, "bob@acme.example", u.Email)
		assert.False(t, u.EmailVerified)
		row := w.names(ctx, t, u.ID)["bob@acme.example"]
		assert.Equal(t, identity.IdentifierUnproved, row.State)
		assert.Zero(t, row.ProvedAtMs)
		assert.Zero(t, row.LastUsedAtMs)
		assert.True(t, row.IsMain)
		assert.Empty(t, w.marksOf(ctx, t, u.ID), "typing a company's address gives the company nothing")
		assert.Equal(t, []string{eventCreated}, w.events.of(u.ID))
	})

	t.Run("by a company", func(t *testing.T) {
		w.policy.RecoveryAddresses = true
		defer func() { w.policy.RecoveryAddresses = false }()
		recovery := w.email(ctx, t, "carol@example.com")
		u, err := w.makes(ctx, identity.NewAccount{
			Names: []identity.Name{
				w.typed(ctx, t, identity.KindUsername, "carol@acme.example"), w.email(ctx, t, "carol@acme.example"),
			},
			TenantID: acme, PasswordHash: "a hash", Recovery: &recovery,
		})
		require.NoError(t, err)
		assert.Equal(t, acme, u.ManagedByTenantID)
		assert.Equal(t, profileStart, u.SetUpAtMs, "nobody has to set it up")
		assert.True(t, u.EmailVerified, "the company speaks for its domain")
		rows, err := w.s.Of(ctx, u.ID)
		require.NoError(t, err)
		require.Len(t, rows, 3)
		for _, row := range rows {
			assert.Zero(t, row.ProvedAtMs, "nobody proved the %s", row.Kind)
			if row.Use == identity.ForRecovery {
				assert.Equal(t, "carol@example.com", row.Value)
				assert.Equal(t, identity.IdentifierUnproved, row.State)
				assert.Empty(t, row.OfferedByTenantID)
				continue
			}
			assert.Equal(t, identity.IdentifierActive, row.State)
			assert.Equal(t, acme, row.OfferedByTenantID)
			assert.Equal(t, row.Kind == identity.KindEmail, row.IsMain)
		}
		assert.Equal(t, map[string]string{door.HeldPassword: acme, door.HeldIdentifier: acme}, w.marksOf(ctx, t, u.ID))
		assert.Equal(t, []identity.Event{{Type: eventCreated, UserID: u.ID, TenantID: acme}}, w.eventsAbout(u.ID))
		lines := w.linesAbout(ctx, t, auditSignUp, u.ID)
		require.Len(t, lines, 1)
		assert.Equal(t, acme, lines[0].TenantID)
		assert.JSONEq(t, `{"kinds":["username","email"]}`, string(lines[0].Details))
	})

	t.Run("by a company, for somebody who has yet to set it up", func(t *testing.T) {
		dave := w.email(ctx, t, "dave@acme.example")
		u, err := w.makes(ctx, identity.NewAccount{Names: []identity.Name{dave}, TenantID: acme, Status: identity.StatusInvited})
		require.NoError(t, err)
		assert.Equal(t, identity.StatusInvited, u.Status)
		assert.Zero(t, u.SetUpAtMs)
		assert.Equal(t, u.ID, w.holderOf(ctx, t, dave))
		assert.Empty(t, w.eventsAbout(u.ID))
		assert.Empty(t, w.linesAbout(ctx, t, auditSignUp, u.ID))
	})

	t.Run("by an admin, for a child", func(t *testing.T) {
		u, err := w.makes(ctx, identity.NewAccount{
			Names: []identity.Name{w.email(ctx, t, "erin@example.com")}, ByAdmin: true, DateOfBirthMs: profileBorn(10),
		})
		require.NoError(t, err)
		assert.Equal(t, identity.StatusActive, u.Status, "no parent is asked again")
		assert.False(t, u.EmailVerified)
		row := w.names(ctx, t, u.ID)["erin@example.com"]
		assert.Equal(t, identity.IdentifierActive, row.State)
		assert.Zero(t, row.ProvedAtMs)
		assert.Empty(t, row.OfferedByTenantID)
		assert.Equal(t, []string{eventCreated}, w.events.of(u.ID))
	})

	t.Run("by a child", func(t *testing.T) {
		u, err := w.makes(ctx, identity.NewAccount{
			Names: []identity.Name{w.typed(ctx, t, identity.KindUsername, "finn")}, DateOfBirthMs: profileBorn(10),
		})
		require.NoError(t, err)
		assert.Equal(t, identity.StatusPendingParentalConsent, u.Status)
		assert.Equal(t, identity.StatusPendingParentalConsent, w.account(ctx, t, u.ID).Status)
	})

	t.Run("by an account at a provider and the address it names", func(t *testing.T) {
		u, err := w.makes(ctx, identity.NewAccount{
			Names: []identity.Name{namesAtGoogle("1001", "gina@example.com"), w.email(ctx, t, "gina@example.com")},
		})
		require.NoError(t, err)
		assert.Equal(t, "gina@example.com", u.Email)
		names := w.names(ctx, t, u.ID)
		require.Len(t, names, 2)
		assert.Equal(t, "google", names["1001"].Source)
		assert.Equal(t, "gina@example.com", names["1001"].Address)
		assert.Equal(t, profileStart, names["1001"].ProvedAtMs)
		assert.False(t, names["1001"].IsMain)
		assert.True(t, names["gina@example.com"].IsMain)
		lines := w.linesAbout(ctx, t, auditSignUp, u.ID)
		require.Len(t, lines, 1)
		assert.JSONEq(t, `{"kinds":["provider","email"]}`, string(lines[0].Details))
	})

	t.Run("without a name", func(t *testing.T) {
		u, err := w.makes(ctx, identity.NewAccount{Anonymous: true})
		require.NoError(t, err)
		assert.True(t, u.IsAnonymous)
		assert.Equal(t, profileStart, u.AnonymousLastSeenMs)
		assert.Empty(t, w.names(ctx, t, u.ID))
		assert.Empty(t, w.eventsAbout(u.ID))
		assert.Empty(t, w.linesAbout(ctx, t, auditSignUp, u.ID))
	})

	t.Run("with the id its caller has for it", func(t *testing.T) {
		id := identity.NewID()
		u, err := w.makes(ctx, identity.NewAccount{UserID: id, Names: []identity.Name{w.typed(ctx, t, identity.KindUsername, "hana")}})
		require.NoError(t, err)
		assert.Equal(t, id, u.ID)
		assert.Equal(t, "hana", u.Username)
	})

	t.Run("a username is in use at once, and nobody proved it", func(t *testing.T) {
		u, err := w.makes(ctx, identity.NewAccount{
			Names:        []identity.Name{w.typed(ctx, t, identity.KindUsername, "hugo"), w.email(ctx, t, "hugo@example.com")},
			PasswordHash: "a hash", Unproved: true,
		})
		require.NoError(t, err)
		names := w.names(ctx, t, u.ID)
		assert.Equal(t, identity.IdentifierActive, names["hugo"].State)
		assert.Equal(t, identity.IdentifierUnproved, names["hugo@example.com"].State)
		u, err = w.makes(ctx, identity.NewAccount{Names: []identity.Name{w.typed(ctx, t, identity.KindUsername, "hugo2")}})
		require.NoError(t, err)
		row := w.names(ctx, t, u.ID)["hugo2"]
		assert.Zero(t, row.ProvedAtMs)
		assert.Zero(t, row.LastUsedAtMs)
	})

	t.Run("by a username that nobody gets any more", func(t *testing.T) {
		before, support := w.accounts(ctx, t), w.typed(ctx, t, identity.KindUsername, "support")
		_, err := w.makes(ctx, identity.NewAccount{Names: []identity.Name{support}, PasswordHash: "a hash"})
		requireProfileRefusal(t, err, connect.CodeInvalidArgument, refusal.UsernameInvalid)
		assert.Equal(t, before, w.accounts(ctx, t))

		has := w.person(ctx, t, identity.User{}, profileUsername("support"))
		assert.Equal(t, has, w.holderOf(ctx, t, support), "whoever has it is found")
		rows, err := w.puts(ctx, has, []identity.Name{support}, namesProved)
		require.NoError(t, err, "and keeps it")
		assert.Equal(t, w.names(ctx, t, has)["support"], rows[0])
	})

	t.Run("with an address that gets it back", func(t *testing.T) {
		recovery := w.email(ctx, t, "ivan@example.com")
		n := identity.NewAccount{
			Names: []identity.Name{w.typed(ctx, t, identity.KindUsername, "ivan")}, PasswordHash: "a hash", Recovery: &recovery,
		}
		u, err := w.makes(ctx, n)
		require.NoError(t, err)
		assert.Len(t, w.names(ctx, t, u.ID), 1, "the project has no such addresses")

		w.policy.RecoveryAddresses = true
		defer func() { w.policy.RecoveryAddresses = false }()
		n.Names = []identity.Name{w.typed(ctx, t, identity.KindUsername, "ivan2")}
		u, err = w.makes(ctx, n)
		require.NoError(t, err)
		assert.Equal(t, "ivan@example.com", u.RecoveryEmail)
		assert.Empty(t, u.Email)
		row := w.names(ctx, t, u.ID)["ivan@example.com"]
		assert.Equal(t, identity.ForRecovery, row.Use)
		assert.Equal(t, identity.IdentifierUnproved, row.State)
		assert.False(t, row.IsMain)
		assert.Empty(t, w.marksOf(ctx, t, u.ID))
	})

	t.Run("by a company's address alone, its password and recovery address count as the company's", func(t *testing.T) {
		w.policy.RecoveryAddresses = true
		defer func() { w.policy.RecoveryAddresses = false }()
		recovery := w.email(ctx, t, "june@example.com")
		u, err := w.makes(ctx, identity.NewAccount{
			Names: []identity.Name{w.email(ctx, t, "june@acme.example")}, PasswordHash: "a hash", Recovery: &recovery,
		})
		require.NoError(t, err)
		assert.Equal(t, map[string]string{door.HeldPassword: acme, door.HeldIdentifier: acme}, w.marksOf(ctx, t, u.ID))
		assert.Equal(t, acme, w.markOf(ctx, t, u.ID, w.names(ctx, t, u.ID)["june@example.com"].ID))
	})

	t.Run("in a project that issues addresses", func(t *testing.T) {
		w.policy.AddressDomain = "accounts.example"
		defer func() { w.policy.AddressDomain = "" }()
		u, err := w.makes(ctx, identity.NewAccount{Names: []identity.Name{w.email(ctx, t, "kim@example.com")}})
		require.NoError(t, err)
		assert.Equal(t, "kim-at-example.com@accounts.example", u.AccountAddress)
		assert.Equal(t, u.AccountAddress, w.account(ctx, t, u.ID).AccountAddress)
	})

	t.Run("where an admin makes none by an address", func(t *testing.T) {
		w.policy.ByEmail = false
		defer func() { w.policy.ByEmail = true }()
		before, liam := w.accounts(ctx, t), w.email(ctx, t, "liam@example.com")
		username := w.typed(ctx, t, identity.KindUsername, "liam")
		_, err := w.makes(ctx, identity.NewAccount{Names: []identity.Name{username, liam}, ByAdmin: true})
		requireProfileRefusal(t, err, connect.CodeFailedPrecondition, refusal.AccountByAddressOff)
		assert.Equal(t, before, w.accounts(ctx, t))
		_, err = w.makes(ctx, identity.NewAccount{Names: []identity.Name{username}, ByAdmin: true})
		require.NoError(t, err)
		_, err = w.makes(ctx, identity.NewAccount{Names: []identity.Name{liam}})
		require.NoError(t, err, "it is no rule about whoever signs up")
	})

	t.Run("outside a transaction", func(t *testing.T) {
		before := w.accounts(ctx, t)
		_, err := w.s.Make(ctx, identity.NewAccount{Names: []identity.Name{w.email(ctx, t, "mia@example.com")}})
		requireProfileFault(t, err)
		assert.Equal(t, before, w.accounts(ctx, t))
	})
}

func TestMakeIsRefused(t *testing.T) {
	t.Parallel()
	w, ctx := newNamesWorld(t)
	acme := w.company(ctx, t, "Acme", "acme.example")

	for n, state := range []string{identity.IdentifierActive, identity.IdentifierOffered, identity.IdentifierSuspended} {
		t.Run("the name is somebody's: "+state, func(t *testing.T) {
			address := "is-" + state + "@example.com"
			holder := w.person(ctx, t, identity.User{}, profileEmail(address, profileState(state)))
			before := w.accounts(ctx, t)
			free := w.typed(ctx, t, identity.KindPhone, fmt.Sprintf("+1555010%d", n))
			_, err := w.makes(ctx, identity.NewAccount{Names: []identity.Name{free, w.email(ctx, t, address)}, PasswordHash: "a hash"})
			requireNamesHeld(t, err)
			assert.NotContains(t, err.Error(), address)
			assert.Equal(t, before, w.accounts(ctx, t), "nothing is left of the new one")
			assert.Empty(t, w.holderOf(ctx, t, free), "nor of its other name")
			assert.Equal(t, holder, w.holderOf(ctx, t, w.email(ctx, t, address)))
			assert.Equal(t, state, w.names(ctx, t, holder)[address].State)
		})
	}

	t.Run("somebody else typed it too, and neither proved it", func(t *testing.T) {
		n := identity.NewAccount{Names: []identity.Name{w.email(ctx, t, "both@example.com")}, PasswordHash: "a hash", Unproved: true}
		first, err := w.makes(ctx, n)
		require.NoError(t, err)
		_, err = w.makes(ctx, n)
		requireNamesHeld(t, err)
		assert.Equal(t, first.ID, w.holderOf(ctx, t, n.Names[0]))
	})

	t.Run("twice in one transaction", func(t *testing.T) {
		before, n := w.accounts(ctx, t), identity.NewAccount{Names: []identity.Name{w.email(ctx, t, "twice@example.com")}}
		err := w.db.InTx(ctx, func(ctx context.Context) error {
			if _, err := w.s.Make(ctx, n); err != nil {
				return err
			}
			_, err := w.s.Make(ctx, n)
			return err
		})
		requireNamesHeld(t, err)
		assert.Equal(t, before, w.accounts(ctx, t))
		assert.Empty(t, w.holderOf(ctx, t, n.Names[0]))
	})

	t.Run("the project keeps it out", func(t *testing.T) {
		w.gate.signUp = func(n identity.Name, invited bool) error {
			if n.Kind == identity.KindEmail && !invited {
				return identity.Refuse(connect.CodePermissionDenied, refusal.SignUpByInvitationOnly, "By invitation only.")
			}
			return nil
		}
		defer func() { w.gate.signUp = nil }()
		account := func(name string) identity.NewAccount {
			return identity.NewAccount{Names: []identity.Name{
				w.typed(ctx, t, identity.KindUsername, name), w.email(ctx, t, name+"@acme.example"),
			}}
		}
		out := func(t *testing.T, n identity.NewAccount) {
			t.Helper()
			before := w.accounts(ctx, t)
			_, err := w.makes(ctx, n)
			requireProfileRefusal(t, err, connect.CodePermissionDenied, refusal.SignUpByInvitationOnly)
			assert.Equal(t, before, w.accounts(ctx, t))
			assert.Empty(t, w.holderOf(ctx, t, n.Names[0]))
		}
		in := func(t *testing.T, n identity.NewAccount) {
			t.Helper()
			u, err := w.makes(ctx, n)
			require.NoError(t, err)
			assert.Equal(t, u.ID, w.holderOf(ctx, t, n.Names[1]))
		}
		out(t, account("nora"))

		invited := account("olaf")
		invited.InvitationID = "an invitation"
		in(t, invited)
		byCompany := account("pia")
		byCompany.TenantID = acme
		in(t, byCompany)
		byAdmin := account("quin")
		byAdmin.ByAdmin = true
		in(t, byAdmin)

		w.invited.values = []string{"rosa@acme.example"}
		in(t, account("rosa"))
		w.joining.values = []string{"sven@acme.example"}
		in(t, account("sven"))
		out(t, account("tara"))

		before := w.accounts(ctx, t)
		w.invited.fails = errors.New("the invitations are away")
		_, err := w.makes(ctx, account("tara"))
		require.ErrorIs(t, err, w.invited.fails)
		w.invited.fails, w.joining.fails = nil, errors.New("the directory is away")
		_, err = w.makes(ctx, account("tara"))
		require.ErrorIs(t, err, w.joining.fails)
		assert.Equal(t, before, w.accounts(ctx, t))
	})
}

// TestMakeTakesWhatSomebodyOnlyTyped has somebody who signed up with an address of a company's and never proved it. The
// company speaks for its domain, so nobody it makes an account for is kept out by that.
func TestMakeTakesWhatSomebodyOnlyTyped(t *testing.T) {
	t.Parallel()
	w, ctx := newNamesWorld(t)
	acme, alice := w.company(ctx, t, "Acme", "acme.example"), w.email(ctx, t, "alice@acme.example")
	typed, err := w.makes(ctx, identity.NewAccount{Names: []identity.Name{alice}, PasswordHash: "a hash", Unproved: true})
	require.NoError(t, err)
	require.Equal(t, typed.ID, w.holderOf(ctx, t, alice))

	_, err = w.makes(ctx, identity.NewAccount{Names: []identity.Name{alice}, ByAdmin: true})
	requireNamesHeld(t, err)
	assert.Equal(t, typed.ID, w.holderOf(ctx, t, alice), "an admin of the project does not speak for the domain")

	made, err := w.makes(ctx, identity.NewAccount{Names: []identity.Name{alice}, TenantID: acme})
	require.NoError(t, err)
	assert.Equal(t, made.ID, w.holderOf(ctx, t, alice))
	assert.Equal(t, acme, made.ManagedByTenantID)
	assert.Len(t, w.linesAbout(ctx, t, auditVoided, typed.ID), 1, "the other account lost it, and is told apart by its own line")
	assert.NotNil(t, w.account(ctx, t, typed.ID), "and is there otherwise")

	_, err = w.makes(ctx, identity.NewAccount{Names: []identity.Name{alice}, TenantID: acme})
	requireNamesHeld(t, err)
	assert.Equal(t, made.ID, w.holderOf(ctx, t, alice), "one that a company gave is nobody else's")
}

func TestMakeAtOnce(t *testing.T) {
	t.Parallel()
	// Two servers on one database, each with what it knows of the keys.
	one, ctx := newNamesWorld(t)
	two := namesWorldOn(one.db)
	servers := []*namesWorld{one, two}
	digested := namesDigested(ctx)

	makesOne := func(ctx context.Context, t *testing.T, name identity.Name) identity.Identifier {
		t.Helper()
		before := one.accounts(ctx, t)
		made := make([]*identity.User, len(servers))
		errs := profileAtOnce(len(servers), func(n int) (err error) {
			made[n], err = servers[n].makes(ctx, identity.NewAccount{Names: []identity.Name{name}})
			return err
		})
		won := slices.Index(errs, nil)
		require.GreaterOrEqual(t, won, 0, "%v", errs)
		requireNamesHeld(t, errs[1-won])
		assert.Equal(t, before+1, one.accounts(ctx, t))
		rows, err := one.s.Of(ctx, made[won].ID)
		require.NoError(t, err)
		require.Len(t, rows, 1)
		return rows[0]
	}

	for round := range 5 {
		makesOne(ctx, t, one.email(ctx, t, fmt.Sprintf("alice%d@example.com", round)))
		makesOne(ctx, t, one.typed(ctx, t, identity.KindPhone, fmt.Sprintf("+1555010%d", round)))
		makesOne(ctx, t, one.typed(ctx, t, identity.KindUsername, fmt.Sprintf("alice%d", round)))
		makesOne(ctx, t, namesAtGoogle(fmt.Sprintf("100%d", round), ""))
	}

	// The second server knows a new key already. The first learns of it as soon as it holds the project's settings.
	for round := range 5 {
		one.keys.oldest, one.keys.newest = 1, 1
		one.keys.onHold = one.keys.add
		two.keys.oldest, two.keys.newest = 1, 2
		address := fmt.Sprintf("bob%d@beta.example", round)
		row := makesOne(digested, t, one.email(digested, t, address))
		assert.Equal(t, namesDigest(2, address), row.Value)
		assert.EqualValues(t, 2, row.ValueKeyVersion)
		assert.Empty(t, row.Address)
	}
}

func TestMakeInvited(t *testing.T) {
	t.Parallel()
	w, ctx := newNamesWorld(t)
	const quota = int64(5) << 30
	alice := w.email(ctx, t, "alice@example.com")
	var made identity.User
	w.within(ctx, t, func(ctx context.Context) (err error) {
		made, err = w.s.MakeInvited(ctx, identity.NewAccount{
			Names: []identity.Name{alice}, Profile: identity.Profile{Name: "Alice"},
		}, roleAdmin, quota)
		return err
	})
	kept := w.account(ctx, t, made.ID)
	for _, u := range []identity.User{made, kept} {
		assert.Equal(t, identity.StatusInvited, u.Status)
		assert.Equal(t, roleAdmin, u.Role)
		assert.Equal(t, quota, u.QuotaBytes)
		assert.Equal(t, "Alice", u.Name)
		assert.Equal(t, "alice@example.com", u.Email)
		assert.False(t, u.EmailVerified)
		assert.Zero(t, u.SetUpAtMs)
	}
	assert.Empty(t, w.eventsAbout(made.ID))
	assert.Empty(t, w.linesAbout(ctx, t, auditSignUp, made.ID))

	_, err := w.makes(ctx, identity.NewAccount{Names: []identity.Name{alice}})
	requireNamesHeld(t, err)
	assert.Equal(t, made.ID, w.holderOf(ctx, t, alice))
	err = w.db.InTx(ctx, func(ctx context.Context) error {
		_, err := w.s.MakeInvited(ctx, identity.NewAccount{Names: []identity.Name{alice}}, roleMember, 0)
		return err
	})
	requireNamesHeld(t, err)
}

func TestPut(t *testing.T) {
	t.Parallel()
	w, ctx := newNamesWorld(t)
	acme := w.company(ctx, t, "Acme", "acme.example", "acme.test")

	t.Run("names nobody has", func(t *testing.T) {
		alice := w.person(ctx, t, identity.User{})
		names := []identity.Name{w.typed(ctx, t, identity.KindPhone, "+15550100"), w.email(ctx, t, "alice@example.com")}
		rows, err := w.puts(ctx, alice, names, namesProved)
		require.NoError(t, err)
		require.Len(t, rows, 2)
		for n, row := range rows {
			assert.Equal(t, names[n].Value, row.Value, "in the order they were given")
			assert.Equal(t, w.live(ctx, t, alice, row.ID), row)
			assert.False(t, row.IsMain, "which is the main one is decided after")
		}
	})

	t.Run("one that somebody else only typed", func(t *testing.T) {
		address := w.email(ctx, t, "bob@example.com")
		mallory := w.person(ctx, t, identity.User{PasswordHash: "a hash"}, profileEmail("bob@example.com", profileUnproved), profilePhone("+15550110"))
		theirs := w.names(ctx, t, mallory)["bob@example.com"].ID
		bob := w.person(ctx, t, identity.User{})
		_, err := w.puts(ctx, bob, []identity.Name{address}, namesTyped)
		requireNamesHeld(t, err)
		assert.Equal(t, mallory, w.holderOf(ctx, t, address), "typing it too takes nothing")

		_, err = w.puts(ctx, bob, []identity.Name{address}, namesProved)
		require.NoError(t, err)
		assert.Equal(t, bob, w.holderOf(ctx, t, address))
		assert.Equal(t, identity.IdentifierTakenBack, w.stateOf(ctx, t, theirs))
		assert.Equal(t, "+15550110", w.mainOf(ctx, t, mallory))
		assert.Equal(t, "a hash", w.account(ctx, t, mallory).PasswordHash)
		assert.Contains(t, w.ended.read(&w.ended.unproved), theirs, "a session opened by it is over")
		assert.Contains(t, w.ended.read(&w.ended.appPasswords), theirs)
		assert.Len(t, w.linesAbout(ctx, t, auditVoided, mallory), 1)
	})

	t.Run("two names of which one is somebody else's", func(t *testing.T) {
		carol := w.person(ctx, t, identity.User{}, profileEmail("carol@example.com"))
		dave := w.person(ctx, t, identity.User{})
		before := w.names(ctx, t, carol)
		_, err := w.puts(ctx, dave, []identity.Name{
			w.typed(ctx, t, identity.KindUsername, "dave"), w.email(ctx, t, "carol@example.com"),
		}, namesProved)
		requireNamesHeld(t, err)
		assert.Empty(t, w.names(ctx, t, dave), "neither goes in")
		assert.Equal(t, before, w.names(ctx, t, carol))
	})

	t.Run("one the account has", func(t *testing.T) {
		erin := w.person(ctx, t, identity.User{}, profileEmail("erin@example.com"))
		had := w.names(ctx, t, erin)["erin@example.com"]
		rows, err := w.puts(ctx, erin, []identity.Name{w.email(ctx, t, "erin@example.com")}, namesProved)
		require.NoError(t, err)
		assert.Equal(t, had.ID, rows[0].ID)
		assert.Equal(t, profileStart, rows[0].ProvedAtMs)
		assert.Len(t, w.names(ctx, t, erin), 1)
	})

	t.Run("two at once with the same names in another order", func(t *testing.T) {
		for round := range 5 {
			names := []identity.Name{
				w.email(ctx, t, fmt.Sprintf("round%d@example.com", round)),
				w.typed(ctx, t, identity.KindPhone, fmt.Sprintf("+1555012%d", round)),
			}
			turned := []identity.Name{names[1], names[0]}
			people := []string{w.person(ctx, t, identity.User{}), w.person(ctx, t, identity.User{})}
			errs := profileAtOnce(2, func(n int) error {
				_, err := w.puts(ctx, people[n], [][]identity.Name{names, turned}[n], namesProved)
				return err
			})
			won := slices.Index(errs, nil)
			require.GreaterOrEqual(t, won, 0, "%v", errs)
			requireNamesHeld(t, errs[1-won])
			assert.Len(t, w.names(ctx, t, people[won]), 2)
			assert.Empty(t, w.names(ctx, t, people[1-won]))
		}
	})

	t.Run("a domain became another name of a company's since the address was read", func(t *testing.T) {
		finn := w.person(ctx, t, identity.User{})
		address, username := w.email(ctx, t, "finn@beta.example"), w.typed(ctx, t, identity.KindUsername, "finn@beta.example")
		require.Equal(t, "finn@beta.example", address.Value)
		w.rules.set("beta.example", &identity.Controller{TenantID: acme, DomainID: "a domain", Domain: "acme.example"})
		rows, err := w.puts(ctx, finn, []identity.Name{address, username}, namesProved)
		require.NoError(t, err)
		for _, row := range rows {
			assert.Equal(t, "finn@acme.example", row.Value, row.Kind)
			assert.Equal(t, "finn@beta.example", row.Address, "mail goes where it was typed")
			assert.Equal(t, "beta.example", row.Domain)
		}
	})

	t.Run("a domain is no other name any more since the address was read", func(t *testing.T) {
		gina := w.person(ctx, t, identity.User{})
		address := w.email(ctx, t, "gina@acme.test")
		require.Equal(t, "gina@acme.example", address.Value)
		w.rules.set("acme.test", nil)
		rows, err := w.puts(ctx, gina, []identity.Name{address}, namesProved)
		require.NoError(t, err)
		assert.Equal(t, "gina@acme.test", rows[0].Value)
	})

	t.Run("it waits for whoever changes the domain or the company", func(t *testing.T) {
		waits := func(hold func(ctx context.Context) error, address string, how placed) (waits bool) {
			hana, name := w.person(ctx, t, identity.User{}), w.email(ctx, t, address)
			w.within(ctx, t, func(held context.Context) error {
				if err := hold(held); err != nil {
					return err
				}
				waits = w.waits(ctx, t, func(ctx context.Context) error {
					_, err := w.s.put(ctx, hana, []identity.Name{name}, how)
					return err
				})
				return nil
			})
			return waits
		}
		domain := func(domain string) func(ctx context.Context) error {
			return func(ctx context.Context) error { return w.s.d.Domains.HoldName(ctx, domain) }
		}
		company := func(ctx context.Context) error {
			_, err := w.s.d.Companies.Lock(ctx, acme)
			return err
		}
		given := namesTyped
		given.State, given.TenantID = identity.IdentifierActive, acme
		assert.True(t, waits(domain("gamma.example"), "hana1@gamma.example", namesProved), "a domain that may become a company's")
		assert.False(t, waits(domain("gamma.example"), "hana2@delta.example", namesProved), "another domain")
		assert.False(t, waits(domain("example.com"), "hana3@example.com", namesProved), "no company can have a public one")
		assert.True(t, waits(company, "hana4@acme.example", namesProved), "the company that has the domain")
		assert.True(t, waits(company, "hana5@delta.example", given), "the company that gives the name")
		assert.False(t, waits(company, "hana6@delta.example", namesProved), "a company that has nothing to do with it")
	})
}

func TestLockWith(t *testing.T) {
	t.Parallel()
	w, ctx := newNamesWorld(t)
	address := w.email(ctx, t, "alice@example.com")
	alice := w.person(ctx, t, identity.User{Name: "Alice"})

	// locksToo says whether an account is locked by a call for another.
	locksToo := func(userID, other string, names ...identity.Name) (too bool) {
		w.within(ctx, t, func(held context.Context) error {
			if _, err := w.s.lockWith(held, userID, names...); err != nil {
				return err
			}
			too = w.waits(ctx, t, func(ctx context.Context) error {
				_, err := w.s.Lock(ctx, other)
				return err
			})
			return nil
		})
		return too
	}

	w.within(ctx, t, func(ctx context.Context) error {
		u, err := w.s.lockWith(ctx, alice, address)
		require.NoError(t, err)
		require.NotNil(t, u)
		assert.Equal(t, "Alice", u.Name, "nobody else has the name")
		u, err = w.s.lockWith(ctx, "", address)
		require.NoError(t, err)
		assert.Nil(t, u, "an account that is about to be made")
		u, err = w.s.lockWith(ctx, "nobody", address)
		require.NoError(t, err)
		assert.Nil(t, u)
		return nil
	})
	assert.True(t, locksToo(alice, alice, address))

	typed := w.person(ctx, t, identity.User{}, profileEmail("typed@example.com", profileUnproved))
	proved := w.person(ctx, t, identity.User{}, profileEmail("proved@example.com"))
	both := []identity.Name{w.email(ctx, t, "typed@example.com"), w.email(ctx, t, "proved@example.com")}
	assert.True(t, locksToo(alice, typed, both...), "who never proved it may lose it")
	assert.True(t, locksToo("", typed, both...))
	assert.False(t, locksToo(alice, proved, both...), "who did keeps it")

	t.Run("two people who each prove what the other only typed", func(t *testing.T) {
		for round := range 5 {
			first, second := fmt.Sprintf("first%d@example.com", round), fmt.Sprintf("second%d@example.com", round)
			people := []string{
				w.person(ctx, t, identity.User{}, profileEmail(first, profileUnproved)),
				w.person(ctx, t, identity.User{}, profileEmail(second, profileUnproved)),
			}
			proves := []identity.Name{w.email(ctx, t, second), w.email(ctx, t, first)}
			for _, err := range profileAtOnce(2, func(n int) error {
				_, err := w.adds(ctx, people[n], proves[n], identity.ForSignIn)
				return err
			}) {
				require.NoError(t, err)
			}
			for n, userID := range people {
				names := w.names(ctx, t, userID)
				require.Len(t, names, 1)
				assert.Equal(t, identity.IdentifierActive, names[proves[n].Value].State)
				assert.Equal(t, proves[n].Value, w.mainOf(ctx, t, userID))
			}
		}
	})

	_, err := w.s.lockWith(ctx, alice, address)
	require.ErrorIs(t, err, errLockOutside)
}

func TestAgain(t *testing.T) {
	t.Parallel()
	w, ctx := newNamesWorld(t)
	acme, beta := w.company(ctx, t, "Acme", "acme.example"), w.company(ctx, t, "Beta", "beta.example")

	// again puts a name into an account that has it, and returns the row before and after.
	again := func(ctx context.Context, t *testing.T, userID, value string, n identity.Name, how placed) (before, after identity.Identifier) {
		t.Helper()
		before, has := w.names(ctx, t, userID)[value]
		require.True(t, has)
		rows, err := w.puts(ctx, userID, []identity.Name{n}, how)
		require.NoError(t, err)
		assert.Equal(t, w.live(ctx, t, userID, before.ID), rows[0], "it is returned as it is now")
		return before, rows[0]
	}

	t.Run("one that was proved before", func(t *testing.T) {
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
		want, now := again(ctx, t, alice, "alice@example.com", w.email(ctx, t, "alice@example.com"), namesProved)
		want.ProvedAtMs, want.LastUsedAtMs = profileStart, profileStart
		assert.Equal(t, want, now, "only the time is new")
		want, now = again(ctx, t, alice, "alice@example.com", w.email(ctx, t, "alice@example.com"), namesProved)
		assert.Equal(t, want, now, "the same again changes nothing")
		want, now = again(ctx, t, alice, "alice@example.com", w.email(ctx, t, "alice@example.com"), namesTyped)
		assert.Equal(t, want, now, "nor does typing it")
	})

	t.Run("one that was only typed", func(t *testing.T) {
		bob := w.person(ctx, t, identity.User{}, profileEmail("bob@example.com", profileUnproved))
		_, now := again(ctx, t, bob, "bob@example.com", w.email(ctx, t, "bob@example.com"), namesProved)
		assert.Equal(t, identity.IdentifierActive, now.State)
		assert.Equal(t, profileStart, now.ProvedAtMs)
	})

	t.Run("one that a company offers", func(t *testing.T) {
		for _, tc := range []struct {
			name, by, status string
			moves, moved     bool
		}{
			{"and that takes the place with it", acme, identity.PlaceActive, true, true},
			{"and that leaves the place where it is", acme, identity.PlaceActive, false, false},
			{"to somebody whose place is stopped", acme, identity.PlaceSuspended, true, false},
			{"whose domain it is no more", beta, identity.PlaceActive, true, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				address := identity.NewID() + "@acme.example"
				carol := w.person(ctx, t, identity.User{})
				own := w.gives(ctx, t, carol, profileEmail(identity.NewID()+"@example.com"))
				id := w.gives(ctx, t, carol, profileEmail(address, namesOffered(tc.by, tc.moves)))
				w.place(ctx, t, tc.by, carol, own, roleMember)
				_, err := w.db.Exec(ctx, `UPDATE tenant_memberships SET status = $3 WHERE project_id = $1 AND user_id = $2`,
					identity.ProjectOf(ctx).ID, carol, tc.status)
				require.NoError(t, err)

				w.places.moved = nil
				_, now := again(ctx, t, carol, address, w.email(ctx, t, address), namesProved)
				assert.Equal(t, identity.IdentifierActive, now.State)
				assert.Equal(t, profileStart, now.ProvedAtMs)
				assert.Equal(t, tc.by, now.OfferedByTenantID)
				assert.False(t, now.OfferMovesPlace)
				if !tc.moved {
					assert.Empty(t, w.places.moved)
					return
				}
				assert.Equal(t, []identity.Places{{TenantID: acme, UserID: carol, IdentifierID: id}}, w.places.moved)
			})
		}
	})

	t.Run("one that only gets the account back", func(t *testing.T) {
		dave := w.person(ctx, t, identity.User{}, profileUsername("dave"), profileEmail("dave@example.com", profileRecovery))
		recovers := namesProved
		recovers.Use = identity.ForRecovery
		_, now := again(ctx, t, dave, "dave@example.com", w.email(ctx, t, "dave@example.com"), recovers)
		assert.Equal(t, identity.ForRecovery, now.Use)
		_, now = again(ctx, t, dave, "dave@example.com", w.email(ctx, t, "dave@example.com"), namesProved)
		assert.Equal(t, identity.ForSignIn, now.Use)
		_, now = again(ctx, t, dave, "dave@example.com", w.email(ctx, t, "dave@example.com"), recovers)
		assert.Equal(t, identity.ForSignIn, now.Use, "it never goes back by a proof")
	})

	t.Run("one its company switched off", func(t *testing.T) {
		erin := w.person(ctx, t, identity.User{}, profileUsername("erin"), profileEmail("erin@acme.example", func(name *identity.Identifier) {
			name.State, name.SuspendedAtMs = identity.IdentifierSuspended, profileStart-profileDay
		}))
		want, now := again(ctx, t, erin, "erin@acme.example", w.email(ctx, t, "erin@acme.example"), namesProved)
		want.ProvedAtMs, want.LastUsedAtMs = profileStart, profileStart
		assert.Equal(t, want, now)
	})

	t.Run("an account at a provider", func(t *testing.T) {
		finn := w.person(ctx, t, identity.User{}, namesGoogle("1001", "finn@example.com"))
		_, now := again(ctx, t, finn, "1001", namesAtGoogle("1001", "finn@acme.example"), namesProved)
		assert.Equal(t, "finn@acme.example", now.Address, "it names another address now")
		assert.Equal(t, "acme.example", now.Domain)
		_, now = again(ctx, t, finn, "1001", namesAtGoogle("1001", ""), namesProved)
		assert.Equal(t, "finn@acme.example", now.Address, "it names none this time")
	})

	t.Run("one that is kept under the key from before", func(t *testing.T) {
		ctx := namesDigested(ctx)
		w.keys.add()
		gina := w.person(ctx, t, identity.User{}, namesKeptAs(1, "gina@acme.example"), namesGoogle("1002", "", func(name *identity.Identifier) {
			name.Address, name.Domain, name.ValueKeyVersion = namesDigest(1, "gina@acme.example"), "acme.example", 1
		}))
		want, now := again(ctx, t, gina, namesDigest(1, "gina@acme.example"), w.email(ctx, t, "gina@acme.example"), namesProved)
		want.Value, want.ValueKeyVersion = namesDigest(2, "gina@acme.example"), 2
		want.ProvedAtMs, want.LastUsedAtMs = profileStart, profileStart
		assert.Equal(t, want, now)
		_, now = again(ctx, t, gina, "1002", namesAtGoogle("1002", "gina@acme.example"), namesProved)
		assert.Equal(t, namesDigest(2, "gina@acme.example"), now.Address)
		assert.EqualValues(t, 2, now.ValueKeyVersion)

		// A proof keeps the first form of the address, and no more of it.
		hugo := w.person(ctx, t, identity.User{}, namesKeptAs(1, "hugo@acme.example"))
		forms, err := w.s.Kept(ctx, w.email(ctx, t, "hugo@acme.example"))
		require.NoError(t, err)
		proved := forms[0]
		assert.True(t, proved.Names(namesDigest(1, "hugo@acme.example")), "the row that stands under the key from before")
		holder, err := w.s.Holder(ctx, proved)
		require.NoError(t, err)
		require.NotNil(t, holder)
		assert.Equal(t, hugo, holder.UserID)
		want, now = again(ctx, t, hugo, namesDigest(1, "hugo@acme.example"), proved, namesProved)
		want.Value, want.ValueKeyVersion = namesDigest(2, "hugo@acme.example"), 2
		want.ProvedAtMs, want.LastUsedAtMs = profileStart, profileStart
		assert.Equal(t, want, now)

		// Whoever has an account that a company made signs in after a new key as well.
		ivan := w.person(ctx, t, identity.User{ManagedByTenantID: acme}, namesKeptAs(1, "ivan@acme.example"))
		had := w.names(ctx, t, ivan)[namesDigest(1, "ivan@acme.example")]
		moved, err := w.adds(ctx, ivan, w.email(ctx, t, "ivan@acme.example"), identity.ForSignIn)
		require.NoError(t, err)
		assert.Equal(t, had.ID, moved.ID)
		assert.Equal(t, namesDigest(2, "ivan@acme.example"), moved.Value)
		assert.Empty(t, w.teller.of(tellWayAdded, ivan))
	})
}

func TestNewRow(t *testing.T) {
	t.Parallel()
	const now = int64(1000)
	address := identity.Name{Kind: identity.KindEmail, Value: "alice@acme.example", Address: "alice+x@acme.test", Domain: "acme.test"}
	row := func(change func(*identity.Identifier)) identity.Identifier {
		want := identity.Identifier{
			ProjectID: "a project", UserID: "alice", Kind: identity.KindEmail, Value: "alice@acme.example",
			Address: "alice+x@acme.test", Domain: "acme.test", Use: identity.ForSignIn, State: identity.IdentifierActive, AddedAtMs: now,
		}
		change(&want)
		return want
	}
	for _, tc := range []struct {
		name string
		of   identity.Name
		how  placed
		want identity.Identifier
	}{
		{
			"proved", address,
			placed{Use: identity.ForSignIn, State: identity.IdentifierActive, ProvedAtMs: now},
			row(func(i *identity.Identifier) { i.ProvedAtMs, i.LastUsedAtMs = now, now }),
		},
		{
			"only typed", address,
			placed{Use: identity.ForRecovery, State: identity.IdentifierUnproved},
			row(func(i *identity.Identifier) { i.Use, i.State = identity.ForRecovery, identity.IdentifierUnproved }),
		},
		{
			"given by a company", address,
			placed{Use: identity.ForSignIn, State: identity.IdentifierActive, TenantID: "acme"},
			row(func(i *identity.Identifier) { i.OfferedByTenantID = "acme" }),
		},
		{
			"offered with the place", address,
			placed{Use: identity.ForSignIn, State: identity.IdentifierOffered, TenantID: "acme", MovesPlace: true},
			row(func(i *identity.Identifier) {
				i.State, i.OfferedByTenantID, i.OfferMovesPlace = identity.IdentifierOffered, "acme", true
			}),
		},
		{
			"switched off", address,
			placed{Use: identity.ForSignIn, State: identity.IdentifierSuspended, ProvedAtMs: 500},
			row(func(i *identity.Identifier) {
				i.State, i.SuspendedAtMs, i.ProvedAtMs, i.LastUsedAtMs = identity.IdentifierSuspended, now, 500, 500
			}),
		},
		{
			"a digest",
			identity.Name{Kind: identity.KindEmail, Value: "a digest", Domain: "acme.test", KeyVersion: 3},
			placed{Use: identity.ForSignIn, State: identity.IdentifierActive},
			row(func(i *identity.Identifier) { i.Value, i.Address, i.ValueKeyVersion = "a digest", "", 3 }),
		},
		{
			"an account at a provider", namesAtGoogle("1001", "alice@example.com"),
			placed{Use: identity.ForSignIn, State: identity.IdentifierActive},
			row(func(i *identity.Identifier) {
				i.Kind, i.Source, i.Value = identity.KindProvider, "google", "1001"
				i.Address, i.Domain = "alice@example.com", "example.com"
			}),
		},
		{
			"a number",
			identity.Name{Kind: identity.KindPhone, Value: "+15550100", Address: "+15550100"},
			placed{Use: identity.ForSignIn, State: identity.IdentifierActive},
			row(func(i *identity.Identifier) {
				i.Kind, i.Value, i.Address, i.Domain = identity.KindPhone, "+15550100", "", ""
			}),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := newRow("a project", "alice", tc.of, tc.how, now)
			assert.NotEmpty(t, got.ID)
			got.ID = ""
			assert.Equal(t, tc.want, got)
		})
	}
	assert.NotEqual(t, newRow("p", "u", address, namesProved, now).ID, newRow("p", "u", address, namesProved, now).ID)
}

// namesTeller notes which names an account has at the moment it is told something, as that is whom a message goes to.
type namesTeller struct {
	*profileTeller
	w   *namesWorld
	had []string
}

func (n *namesTeller) Tell(ctx context.Context, kind string, about identity.Told) error {
	rows, err := n.w.s.d.Identifiers.Of(ctx, about.UserID)
	if err != nil {
		return err
	}
	for _, row := range rows {
		n.had = append(n.had, row.Value)
	}
	return n.profileTeller.Tell(ctx, kind, about)
}

func TestAdd(t *testing.T) {
	t.Parallel()
	w, ctx := newNamesWorld(t)
	acme := w.company(ctx, t, "Acme", "acme.example")
	teller := &namesTeller{profileTeller: w.teller, w: w}
	w.s.d.Teller = teller
	told := func(userID, what, which string) []identity.Told {
		return []identity.Told{{
			ProjectID: identity.ProjectOf(ctx).ID, UserID: userID, Fields: map[string]string{"what": what, "which": which},
		}}
	}

	for n, tc := range []struct {
		name, use, which, line string
		of                     identity.Name
	}{
		{
			"an address", identity.ForSignIn, "alice+work@delta.example", `{"kind":"email","provider":"","use":"sign_in"}`,
			w.email(ctx, t, "Alice+work@delta.example"),
		},
		{
			"a number", identity.ForSignIn, "+15550100", `{"kind":"phone","provider":"","use":"sign_in"}`,
			w.typed(ctx, t, identity.KindPhone, "00 1 555 0100"),
		},
		{
			"an account at a provider", identity.ForSignIn, "alice@example.com", `{"kind":"provider","provider":"google","use":"sign_in"}`,
			namesAtGoogle("1001", "alice@example.com"),
		},
		{
			"an account at a provider that names no address", identity.ForSignIn, "", `{"kind":"provider","provider":"google","use":"sign_in"}`,
			namesAtGoogle("1002", ""),
		},
		{
			"an address that gets the account back", identity.ForRecovery, "back@example.com", `{"kind":"email","provider":"","use":"recovery"}`,
			w.email(ctx, t, "back@example.com"),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w.policy.RecoveryAddresses = true
			defer func() { w.policy.RecoveryAddresses = false }()
			own := fmt.Sprintf("own%d@example.com", n)
			alice := w.person(ctx, t, identity.User{}, profileEmail(own))
			teller.had = nil
			added, err := w.adds(ctx, alice, tc.of, tc.use)
			require.NoError(t, err)
			assert.Equal(t, w.live(ctx, t, alice, added.ID), added)
			assert.Equal(t, tc.of.Value, added.Value)
			assert.Equal(t, tc.use, added.Use)
			assert.Equal(t, identity.IdentifierActive, added.State)
			assert.Equal(t, profileStart, added.ProvedAtMs)
			assert.Equal(t, own, w.mainOf(ctx, t, alice))
			assert.Empty(t, w.marksOf(ctx, t, alice))
			assert.Equal(t, told(alice, tc.of.Kind, tc.which), w.teller.of(tellWayAdded, alice))
			assert.Equal(t, []string{own}, teller.had, "the new one is not among those told")
			assert.Equal(t, []string{eventUpdated}, w.events.of(alice))
			lines := w.linesAbout(ctx, t, auditLinked, alice)
			require.Len(t, lines, 1)
			assert.JSONEq(t, tc.line, string(lines[0].Details))
		})
	}

	t.Run("one that another account has", func(t *testing.T) {
		bob := w.person(ctx, t, identity.User{}, profileEmail("bob@example.com"))
		carol := w.person(ctx, t, identity.User{}, profileEmail("carol@example.com"))
		_, err := w.adds(ctx, carol, w.email(ctx, t, "bob@example.com"), identity.ForSignIn)
		requireNamesHeld(t, err)
		assert.NotContains(t, err.Error(), bob)
		assert.Len(t, w.names(ctx, t, carol), 1)
		assert.Empty(t, w.teller.of(tellWayAdded, carol))
		assert.Empty(t, w.events.of(carol))
	})

	t.Run("one the account has", func(t *testing.T) {
		dave := w.person(ctx, t, identity.User{}, profileEmail("dave@example.com"))
		added, err := w.adds(ctx, dave, w.email(ctx, t, "dave@example.com"), identity.ForSignIn)
		require.NoError(t, err)
		assert.Equal(t, w.names(ctx, t, dave)["dave@example.com"], added)
		assert.True(t, added.IsMain)
		assert.Equal(t, profileStart, added.ProvedAtMs)
		assert.Empty(t, w.teller.of(tellWayAdded, dave))
		assert.Empty(t, w.events.of(dave))
		assert.Empty(t, w.linesAbout(ctx, t, auditLinked, dave))
	})

	t.Run("one a company offered to the account", func(t *testing.T) {
		erin := w.person(ctx, t, identity.User{}, profileEmail("erin@example.com"))
		offered := w.gives(ctx, t, erin, profileEmail("erin@acme.example", namesOffered(acme, false)))
		added, err := w.adds(ctx, erin, w.email(ctx, t, "erin@acme.example"), identity.ForSignIn)
		require.NoError(t, err)
		assert.Equal(t, offered, added.ID)
		assert.Equal(t, identity.IdentifierActive, added.State)
		assert.Empty(t, w.teller.of(tellWayAdded, erin), "the company told of it when it offered it")
	})

	t.Run("the first address of an account with a number", func(t *testing.T) {
		w.policy.AddressDomain = "accounts.example"
		defer func() { w.policy.AddressDomain = "" }()
		finn := w.person(ctx, t, identity.User{}, profilePhone("+15550111"))
		added, err := w.adds(ctx, finn, w.email(ctx, t, "finn@example.com"), identity.ForSignIn)
		require.NoError(t, err)
		assert.True(t, added.IsMain, "it is returned as it is after all of it")
		assert.Equal(t, "finn@example.com", w.mainOf(ctx, t, finn))
		assert.Equal(t, "finn-at-example.com@accounts.example", w.account(ctx, t, finn).AccountAddress)
	})

	t.Run("in a project that keeps a digest", func(t *testing.T) {
		gina := w.person(ctx, t, identity.User{}, profileEmail("gina@example.com"))
		digested := namesDigested(ctx)
		added, err := w.adds(digested, gina, w.email(digested, t, "gina@delta.example"), identity.ForSignIn)
		require.NoError(t, err)
		assert.Equal(t, namesDigest(1, "gina@delta.example"), added.Value)
		assert.Equal(t, told(gina, identity.KindEmail, "•••@delta.example"), w.teller.of(tellWayAdded, gina))
	})
}

func TestAddIsMarked(t *testing.T) {
	t.Parallel()
	w, ctx := newNamesWorld(t)
	acme := w.company(ctx, t, "Acme", "acme.example")
	w.company(ctx, t, "Beta", "beta.example")
	adds := func(t *testing.T, userID string, n identity.Name) string {
		t.Helper()
		added, err := w.adds(ctx, userID, n, identity.ForSignIn)
		require.NoError(t, err)
		return added.ID
	}

	t.Run("only a company's address opens the account", func(t *testing.T) {
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@acme.example"))
		phone := w.typed(ctx, t, identity.KindPhone, "+15550100")
		id := adds(t, alice, phone)
		assert.Equal(t, acme, w.markOf(ctx, t, alice, id))
		assert.Equal(t, id, adds(t, alice, phone))
		assert.Equal(t, acme, w.markOf(ctx, t, alice, id), "proving it again there does not make it the person's own")

		w.gives(ctx, t, alice, profileEmail("alice@example.com"))
		assert.Equal(t, id, adds(t, alice, phone))
		assert.Empty(t, w.markOf(ctx, t, alice, id), "beside a way of their own it does")
	})

	t.Run("what the company offered is not marked for anybody until it is taken", func(t *testing.T) {
		bob := w.person(ctx, t, identity.User{}, profileEmail("bob@acme.example"))
		offered := w.gives(ctx, t, bob, profileEmail("robert@acme.example", namesOffered(acme, false)))
		assert.Empty(t, w.markOf(ctx, t, bob, offered))
		assert.Equal(t, offered, adds(t, bob, w.email(ctx, t, "robert@acme.example")))
		assert.Equal(t, acme, w.markOf(ctx, t, bob, offered))
	})

	for name, tc := range map[string]struct {
		number string
		beside identity.Identifier
	}{
		"a number of their own beside it": {"+15550111", profilePhone("+15550121")},
		"another company's beside it":     {"+15550112", profileEmail("carol@beta.example")},
	} {
		t.Run(name, func(t *testing.T) {
			carol := w.person(ctx, t, identity.User{}, profileEmail(identity.NewID()+"@acme.example"), tc.beside)
			id := adds(t, carol, w.typed(ctx, t, identity.KindPhone, tc.number))
			assert.Empty(t, w.markOf(ctx, t, carol, id))
		})
	}
}

func TestAddIsRefused(t *testing.T) {
	t.Parallel()
	w, ctx := newNamesWorld(t)
	acme := w.company(ctx, t, "Acme", "acme.example")
	limited := namesWays(ctx, func(ways *identity.ProjectWays) { ways.MaxEmails, ways.MaxPhones, ways.MaxProviders = 1, 1, 1 })
	onlyPublic := namesWays(ctx, func(ways *identity.ProjectWays) { ways.OwnAddresses = onlyPublicMail })
	free := w.email(ctx, t, "free@example.com")
	person := func(u identity.User, names ...identity.Identifier) string { return w.person(ctx, t, u, names...) }

	refused := func(ctx context.Context, t *testing.T, userID string, n identity.Name, use string, code connect.Code, reason refusal.Reason) {
		t.Helper()
		before := w.names(ctx, t, userID)
		_, err := w.adds(ctx, userID, n, use)
		requireProfileRefusal(t, err, code, reason)
		assert.Equal(t, before, w.names(ctx, t, userID))
		assert.Empty(t, w.holderOf(ctx, t, n))
		assert.Empty(t, w.teller.of(tellWayAdded, userID))
		assert.Empty(t, w.events.of(userID))
	}
	for _, tc := range []struct {
		name   string
		ctx    context.Context
		userID string
		of     identity.Name
		code   connect.Code
		reason refusal.Reason
	}{
		{
			"one address too many", limited, person(identity.User{}, profileEmail("one@example.com")), free,
			connect.CodeResourceExhausted, refusal.IdentifierTooMany,
		},
		{
			"one number too many", limited, person(identity.User{}, profilePhone("+15550110")),
			w.typed(ctx, t, identity.KindPhone, "+15550111"), connect.CodeResourceExhausted, refusal.IdentifierTooMany,
		},
		{
			"one provider too many", limited, person(identity.User{}, namesGoogle("1001", "")),
			namesAtGoogle("1002", ""), connect.CodeResourceExhausted, refusal.IdentifierTooMany,
		},
		{
			"an account a company made", ctx, person(identity.User{ManagedByTenantID: acme}, profileUsername("bob@acme.example")), free,
			connect.CodeFailedPrecondition, refusal.AccountOfCompany,
		},
		{
			"an account that is part of another", ctx,
			person(identity.User{Status: identity.StatusDeactivated, MergedIntoUserID: "another"}), free,
			connect.CodeFailedPrecondition, refusal.AccountMerged,
		},
		{
			"an account that waits to be deleted", ctx, person(identity.User{Status: identity.StatusPendingDeletion}), free,
			connect.CodeFailedPrecondition, refusal.AccountDeletionWaits,
		},
		{
			"an account that is out of use", ctx, person(identity.User{Status: identity.StatusDeactivated}), free,
			connect.CodeFailedPrecondition, refusal.AccountStateUnsuited,
		},
		{"an account that is not there", ctx, "nobody", free, connect.CodeNotFound, refusal.AccountUnknown},
		{
			"an employer's address on an account with nothing of the person's own", onlyPublic,
			person(identity.User{}, profileUsername("carol")), w.email(ctx, t, "carol@delta.example"),
			connect.CodeFailedPrecondition, refusal.IdentifierNotOwn,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			refused(tc.ctx, t, tc.userID, tc.of, identity.ForSignIn, tc.code, tc.reason)
		})
	}

	t.Run("a name the project keeps out", func(t *testing.T) {
		w.gate.signIn = func(n identity.Name) error {
			if n.Domain == "delta.example" {
				return identity.Refuse(connect.CodePermissionDenied, refusal.SignUpByInvitationOnly, "Not here.")
			}
			return nil
		}
		defer func() { w.gate.signIn = nil }()
		refused(ctx, t, person(identity.User{}, profilePhone("+15550112")), w.email(ctx, t, "dave@delta.example"),
			identity.ForSignIn, connect.CodePermissionDenied, refusal.SignUpByInvitationOnly)
	})

	t.Run("what an account a company made has for getting it back does not begin to sign in", func(t *testing.T) {
		dan := person(identity.User{ManagedByTenantID: acme},
			profileUsername("dan@acme.example"), profileEmail("dan@example.com", profileRecovery))
		before := w.names(ctx, t, dan)
		_, err := w.adds(ctx, dan, w.email(ctx, t, "dan@example.com"), identity.ForSignIn)
		requireProfileRefusal(t, err, connect.CodeFailedPrecondition, refusal.AccountOfCompany)
		assert.Equal(t, before, w.names(ctx, t, dan))
	})

	t.Run("an account a company made is given its person at that company's own sign-in, and at no other", func(t *testing.T) {
		w.company(ctx, t, "Beta", "beta.example")
		gwen := person(identity.User{ManagedByTenantID: acme}, profileUsername("gwen@acme.example"))
		at := func(domain string) identity.Name {
			return identity.Name{Kind: identity.KindCompany, Source: "connection", Value: "gwen at " + domain, Domain: domain}
		}
		refused(ctx, t, gwen, at("beta.example"), identity.ForSignIn, connect.CodeFailedPrecondition, refusal.AccountOfCompany)
		refused(ctx, t, gwen, at("nobody.example"), identity.ForSignIn, connect.CodeFailedPrecondition, refusal.AccountOfCompany)
		added, err := w.adds(ctx, gwen, at("acme.example"), identity.ForSignIn)
		require.NoError(t, err)
		assert.Equal(t, "gwen at acme.example", added.Value)
	})

	t.Run("a name that cannot get an account back", func(t *testing.T) {
		erin := person(identity.User{}, profilePhone("+15550113"))
		refused(ctx, t, erin, free, identity.ForRecovery, connect.CodeFailedPrecondition, refusal.IdentifierChangeInvalid)
		w.policy.RecoveryAddresses = true
		defer func() { w.policy.RecoveryAddresses = false }()
		refused(ctx, t, erin, namesAtGoogle("1003", ""), identity.ForRecovery,
			connect.CodeFailedPrecondition, refusal.IdentifierChangeInvalid)
		_, err := w.adds(ctx, erin, free, identity.ForRecovery)
		require.NoError(t, err)
	})

	t.Run("an employer's address is taken beside one of the person's own", func(t *testing.T) {
		finn := person(identity.User{}, profileUsername("finn"))
		_, err := w.adds(onlyPublic, finn, w.email(ctx, t, "finn@example.com"), identity.ForSignIn)
		require.NoError(t, err)
		_, err = w.adds(onlyPublic, finn, w.email(ctx, t, "finn@delta.example"), identity.ForSignIn)
		require.NoError(t, err)
	})

	_, err := w.s.Add(ctx, person(identity.User{}), w.email(ctx, t, "outside@example.com"), identity.ForSignIn)
	require.ErrorIs(t, err, errLockOutside)
}

func TestAddInPlace(t *testing.T) {
	t.Parallel()
	w, ctx := newNamesWorld(t)
	ctx = namesWays(ctx, func(ways *identity.ProjectWays) { ways.MaxEmails = 1 })
	alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
	bob := w.person(ctx, t, identity.User{}, profileEmail("bob@example.com"))
	before, theirs := w.names(ctx, t, alice)["alice@example.com"], w.names(ctx, t, bob)["bob@example.com"]
	next := w.email(ctx, t, "alice.new@example.com")

	inPlace := func(goesID string) (added identity.Identifier, err error) {
		err = w.db.InTx(ctx, func(ctx context.Context) error {
			added, err = w.s.addInPlace(ctx, alice, next, identity.ForSignIn, goesID)
			return err
		})
		return added, err
	}
	for name, goesID := range map[string]string{"none": "", "one of another account": theirs.ID, "one that is not there": "nothing"} {
		_, err := inPlace(goesID)
		requireProfileRefusal(t, err, connect.CodeResourceExhausted, refusal.IdentifierTooMany)
		assert.Len(t, w.names(ctx, t, alice), 1, name)
	}

	added, err := inPlace(before.ID)
	require.NoError(t, err)
	assert.Equal(t, "alice.new@example.com", added.Value)
	assert.Equal(t, before, w.names(ctx, t, alice)["alice@example.com"], "its caller takes the other off")
	assert.Len(t, w.names(ctx, t, alice), 2)
	assert.Len(t, w.names(ctx, t, bob), 1)
}

func TestFits(t *testing.T) {
	t.Parallel()
	ways := identity.ProjectWays{MaxEmails: 2, MaxPhones: 1, MaxProviders: 3}
	rows := func(n int, kind string, change ...func(*identity.Identifier)) []identity.Identifier {
		all := make([]identity.Identifier, n)
		for i := range all {
			all[i] = profileName(identity.Identifier{Kind: kind}, change...)
		}
		return all
	}
	for _, tc := range []struct {
		name string
		ways identity.ProjectWays
		has  []identity.Identifier
		kind string
		want bool
	}{
		{"the first address", ways, nil, identity.KindEmail, true},
		{"one address under", ways, rows(1, identity.KindEmail), identity.KindEmail, true},
		{"as many addresses as may be", ways, rows(2, identity.KindEmail), identity.KindEmail, false},
		{"more of them than may be by now", ways, rows(4, identity.KindEmail), identity.KindEmail, false},
		{"an offered one counts", ways, rows(2, identity.KindEmail, namesOffered("acme", false)), identity.KindEmail, false},
		{"one for recovery counts", ways, rows(2, identity.KindEmail, profileRecovery), identity.KindEmail, false},
		{"the first number", ways, rows(2, identity.KindEmail), identity.KindPhone, true},
		{"as many numbers as may be", ways, rows(1, identity.KindPhone), identity.KindPhone, false},
		{"one provider under", ways, rows(2, identity.KindProvider), identity.KindProvider, true},
		{"as many providers as may be", ways, rows(3, identity.KindProvider), identity.KindProvider, false},
		{"a company's own sign-in beside them", ways, rows(3, identity.KindProvider), identity.KindCompany, true},
		{"a provider beside companies' own", ways, rows(3, identity.KindCompany), identity.KindProvider, true},
		{"a username", ways, rows(9, identity.KindUsername), identity.KindUsername, true},
		{"none at all", identity.ProjectWays{}, nil, identity.KindPhone, false},
	} {
		assert.Equal(t, tc.want, fits(tc.ways, tc.has, identity.Name{Kind: tc.kind}), tc.name)
	}
}

func TestNotOwn(t *testing.T) {
	t.Parallel()
	email, phone := identity.Name{Kind: identity.KindEmail, Domain: "acme.example"}, identity.Name{Kind: identity.KindPhone}
	for _, tc := range []struct {
		name   string
		own    string
		has    []identity.Identifier
		of     identity.Name
		public bool
		want   bool
	}{
		{"a work address on an account with nothing", onlyPublicMail, nil, email, false, true},
		{"beside a username", onlyPublicMail, []identity.Identifier{profileUsername("alice")}, email, false, true},
		{"beside another work address", onlyPublicMail, []identity.Identifier{profileEmail("alice@beta.example")}, email, false, true},
		{"beside a number", onlyPublicMail, []identity.Identifier{profilePhone("+15550100")}, email, false, false},
		{"beside a number nobody proved", onlyPublicMail, []identity.Identifier{profilePhone("+15550100", profileUnproved)}, email, false, true},
		{"a public address", onlyPublicMail, nil, email, true, false},
		{"a number", onlyPublicMail, nil, phone, false, false},
		{"in a project that takes any", "any", nil, email, false, false},
	} {
		ways := identity.ProjectWays{OwnAddresses: tc.own}
		v := identity.Visitor{Project: ways, Identifiers: tc.has}
		assert.Equal(t, tc.want, notOwn(ways, v, tc.of, tc.public), tc.name)
	}
}

func TestSettleMain(t *testing.T) {
	t.Parallel()
	w, ctx := newNamesWorld(t)
	settle := func(ctx context.Context, userID string) (main *identity.Identifier, rows []identity.Identifier, err error) {
		err = w.db.InTx(ctx, func(ctx context.Context) error {
			if _, err := w.s.Lock(ctx, userID); err != nil {
				return err
			}
			if rows, err = w.s.Of(ctx, userID); err != nil {
				return err
			}
			main, err = w.s.settleMain(ctx, userID, rows)
			return err
		})
		return main, rows, err
	}

	t.Run("it moves", func(t *testing.T) {
		alice := w.person(ctx, t, identity.User{}, profilePhone("+15550100"))
		id := w.gives(ctx, t, alice, profileEmail("alice@example.com"))
		main, rows, err := settle(ctx, alice)
		require.NoError(t, err)
		require.NotNil(t, main)
		assert.Equal(t, w.live(ctx, t, alice, id), *main)
		assert.Equal(t, "alice@example.com", w.mainOf(ctx, t, alice))
		assert.False(t, among(rows, id).IsMain, "the rows it was given stay as they were")
	})

	t.Run("it stays", func(t *testing.T) {
		bob := w.person(ctx, t, identity.User{}, profileEmail("bob@example.com"), profileEmail("robert@example.com"))
		main, _, err := settle(ctx, bob)
		require.NoError(t, err)
		require.NotNil(t, main)
		assert.Equal(t, "bob@example.com", main.Value)
		assert.Equal(t, "bob@example.com", w.mainOf(ctx, t, bob))
	})

	t.Run("by who has the domain now", func(t *testing.T) {
		acme := w.company(ctx, t, "Acme", "acme.example")
		given := func(i *identity.Identifier) { i.ProvedAtMs, i.OfferedByTenantID = 0, acme }
		without := func(name string) (main string) {
			userID := w.person(ctx, t, identity.User{})
			w.gives(ctx, t, userID, profileEmail(name+"@acme.example", given, func(i *identity.Identifier) { i.AddedAtMs-- }))
			w.gives(ctx, t, userID, profileEmail(name+"@example.com"))
			settled, _, err := settle(ctx, userID)
			require.NoError(t, err)
			require.NotNil(t, settled)
			return settled.Value
		}
		assert.Equal(t, "erin@acme.example", without("erin"), "the company gave it, and it was added first")
		w.rules.set("acme.example", &identity.Controller{TenantID: "beta", Domain: "acme.example"})
		assert.Equal(t, "eve@example.com", without("eve"), "it does not count as hers any more")
	})

	t.Run("none may be it", func(t *testing.T) {
		carol := w.person(ctx, t, identity.User{}, profileEmail("carol@example.com", profileRecovery), namesGoogle("1001", ""))
		main, _, err := settle(ctx, carol)
		require.NoError(t, err)
		assert.Nil(t, main)
		assert.Empty(t, w.mainOf(ctx, t, carol))
		main, _, err = settle(ctx, carol)
		require.NoError(t, err)
		assert.Nil(t, main, "and none was it before")
	})

	t.Run("two at once", func(t *testing.T) {
		dave := w.person(ctx, t, identity.User{})
		w.gives(ctx, t, dave, profileEmail("dave@example.com", func(name *identity.Identifier) { name.AddedAtMs++ }))
		w.gives(ctx, t, dave, profileEmail("david@example.com"))
		for _, err := range profileAtOnce(2, func(int) error {
			_, _, err := settle(ctx, dave)
			return err
		}) {
			require.NoError(t, err)
		}
		assert.Equal(t, "david@example.com", w.mainOf(ctx, t, dave))
	})
}

func TestNextMain(t *testing.T) {
	t.Parallel()
	row := func(id, kind string, added int64, change ...func(*identity.Identifier)) identity.Identifier {
		i := identity.Identifier{
			ID: id, Kind: kind, Use: identity.ForSignIn, State: identity.IdentifierActive, AddedAtMs: added, ProvedAtMs: added,
		}
		for _, c := range change {
			c(&i)
		}
		return i
	}
	isMain := func(i *identity.Identifier) { i.IsMain = true }
	given := func(i *identity.Identifier) { i.ProvedAtMs, i.OfferedByTenantID = 0, "acme" }
	// givenBefore is an address of a company that does not have the domain any more.
	givenBefore := func(i *identity.Identifier) { i.ProvedAtMs, i.OfferedByTenantID = 0, "beta" }
	inUse := func(i *identity.Identifier) { i.ProvedAtMs = 0 }
	off := profileState(identity.IdentifierSuspended)
	for _, tc := range []struct {
		name string
		rows []identity.Identifier
		want string
	}{
		{"nothing", nil, ""},
		{"an address joins a number", []identity.Identifier{row("a", identity.KindPhone, 1, isMain), row("b", identity.KindEmail, 2)}, "b"},
		{"a number joins a username", []identity.Identifier{row("a", identity.KindUsername, 1, isMain), row("b", identity.KindPhone, 2)}, "a"},
		{"a number before a username, where neither is it", []identity.Identifier{row("a", identity.KindUsername, 1), row("b", identity.KindPhone, 2)}, "b"},
		{"the main one stays", []identity.Identifier{row("a", identity.KindEmail, 1), row("b", identity.KindEmail, 2, isMain)}, "b"},
		{
			"a typed one that is it stays",
			[]identity.Identifier{row("a", identity.KindEmail, 1), row("b", identity.KindEmail, 2, isMain, profileUnproved)},
			"b",
		},
		{
			"the main one is gone: the one added first",
			[]identity.Identifier{row("a", identity.KindEmail, 3), row("b", identity.KindEmail, 1), row("c", identity.KindEmail, 2)},
			"b",
		},
		{
			"only offered ones",
			[]identity.Identifier{row("a", identity.KindEmail, 1, namesOffered("acme", false)), row("b", identity.KindEmail, 2, namesOffered("acme", true))},
			"",
		},
		{
			"one for recovery is never it",
			[]identity.Identifier{row("a", identity.KindEmail, 1, profileRecovery, isMain), row("b", identity.KindUsername, 2)},
			"b",
		},
		{"nor an account elsewhere", []identity.Identifier{row("a", identity.KindProvider, 1), row("b", identity.KindCompany, 2)}, ""},
		{
			"one that was only typed after one that was proved",
			[]identity.Identifier{row("a", identity.KindEmail, 1, profileUnproved), row("b", identity.KindEmail, 2)},
			"b",
		},
		{
			"and after one a company gave",
			[]identity.Identifier{row("a", identity.KindEmail, 1, profileUnproved), row("b", identity.KindEmail, 2, given)},
			"b",
		},
		{
			"one a company gave as one that was proved",
			[]identity.Identifier{row("a", identity.KindEmail, 1, given), row("b", identity.KindEmail, 2)},
			"a",
		},
		{
			"one of a company that lost the domain after one that was proved",
			[]identity.Identifier{row("a", identity.KindEmail, 1, givenBefore), row("b", identity.KindEmail, 2)},
			"b",
		},
		{
			"but it stays where it is the main one",
			[]identity.Identifier{row("a", identity.KindEmail, 2, givenBefore, isMain), row("b", identity.KindEmail, 1)},
			"a",
		},
		{
			"and it comes before one that was only typed",
			[]identity.Identifier{row("a", identity.KindEmail, 1, profileUnproved), row("b", identity.KindEmail, 2, givenBefore)},
			"b",
		},
		{
			"one an admin typed after one that was proved",
			[]identity.Identifier{row("a", identity.KindEmail, 1, inUse), row("b", identity.KindEmail, 2)},
			"b",
		},
		{
			"a typed address before a number",
			[]identity.Identifier{row("a", identity.KindPhone, 1), row("b", identity.KindEmail, 2, profileUnproved)},
			"b",
		},
		{
			"one that is switched off gives way",
			[]identity.Identifier{row("a", identity.KindEmail, 1, off, isMain), row("b", identity.KindUsername, 2)},
			"b",
		},
		{
			"but not where nothing else is there",
			[]identity.Identifier{row("a", identity.KindEmail, 1, off), row("b", identity.KindEmail, 2, off, isMain), row("c", identity.KindProvider, 3)},
			"b",
		},
		{"a tie", []identity.Identifier{row("b", identity.KindEmail, 1), row("a", identity.KindEmail, 1), row("c", identity.KindEmail, 1)}, "a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows, stand := slices.Clone(tc.rows), map[string]bool{}
			for _, row := range rows {
				stand[row.ID] = row.Stands("acme")
			}
			for range max(1, len(rows)) {
				assert.Equal(t, tc.want, nextMain(rows, stand))
				turned := slices.Clone(rows)
				slices.Reverse(turned)
				assert.Equal(t, tc.want, nextMain(turned, stand), "whatever the order of the rows")
				if len(rows) > 0 {
					rows = append(rows[1:], rows[0])
				}
			}
		})
	}
}

func TestOffer(t *testing.T) {
	t.Parallel()
	w, ctx := newNamesWorld(t)
	acme, beta := w.company(ctx, t, "Acme", "acme.example"), w.company(ctx, t, "Beta", "beta.example")
	offers := func(t *testing.T, userID, address string, atOnce, moves bool) (*identity.Identifier, bool) {
		t.Helper()
		given, changed, err := w.offers(ctx, userID, w.email(ctx, t, address), acme, atOnce, moves)
		require.NoError(t, err)
		if given != nil {
			assert.Equal(t, w.live(ctx, t, userID, given.ID), *given, "it is returned as it is now")
		}
		return given, changed
	}

	t.Run("at once to an account the company made", func(t *testing.T) {
		alice := w.person(ctx, t, identity.User{ManagedByTenantID: acme}, profileUsername("alice@acme.example"))
		given, changed := offers(t, alice, "alice@acme.example", true, true)
		require.NotNil(t, given)
		assert.True(t, changed)
		assert.Equal(t, identity.IdentifierActive, given.State)
		assert.Equal(t, acme, given.OfferedByTenantID)
		assert.Zero(t, given.ProvedAtMs)
		assert.False(t, given.OfferMovesPlace)
		assert.True(t, given.IsMain)
		assert.True(t, w.account(ctx, t, alice).EmailVerified)
		assert.Empty(t, w.eventsAbout(alice), "its caller tells of it")

		same, changed := offers(t, alice, "alice@acme.example", true, false)
		assert.Equal(t, given, same)
		assert.False(t, changed)
	})

	t.Run("to somebody's own account, whatever the project's limits", func(t *testing.T) {
		none := namesWays(ctx, func(ways *identity.ProjectWays) { ways.MaxEmails = 0 })
		bob := w.person(ctx, t, identity.User{}, profilePhone("+15550100"))
		given, changed, err := w.offers(none, bob, w.email(ctx, t, "bob@acme.example"), acme, false, false)
		require.NoError(t, err)
		require.NotNil(t, given)
		assert.True(t, changed)
		assert.Equal(t, identity.IdentifierOffered, given.State)
		assert.Equal(t, "+15550100", w.mainOf(ctx, t, bob), "it is not the main one before it is taken")
		assert.Empty(t, w.account(ctx, t, bob).Email)

		same, changed := offers(t, bob, "bob@acme.example", false, false)
		assert.Equal(t, given, same)
		assert.False(t, changed)
		moves, changed := offers(t, bob, "bob@acme.example", false, true)
		assert.True(t, changed, "from now on it takes the place with it")
		assert.Equal(t, given.ID, moves.ID)
		assert.True(t, moves.OfferMovesPlace)
		assert.Equal(t, identity.IdentifierOffered, moves.State)

		taken, changed := offers(t, bob, "bob@acme.example", true, false)
		assert.True(t, changed)
		assert.Equal(t, given.ID, taken.ID)
		assert.Equal(t, identity.IdentifierActive, taken.State)
		assert.False(t, taken.OfferMovesPlace)
		assert.True(t, taken.IsMain)
	})

	t.Run("one that somebody else has", func(t *testing.T) {
		for _, state := range []string{identity.IdentifierActive, identity.IdentifierOffered, identity.IdentifierSuspended} {
			address := "is-" + state + "@acme.example"
			holder := w.person(ctx, t, identity.User{}, profileEmail(address, profileState(state)))
			before := w.names(ctx, t, holder)
			carol := w.person(ctx, t, identity.User{})
			given, changed := offers(t, carol, address, true, false)
			assert.Nil(t, given, state)
			assert.False(t, changed, state)
			assert.Equal(t, before, w.names(ctx, t, holder), state)
			assert.Empty(t, w.names(ctx, t, carol), state)
		}
	})

	t.Run("one that somebody else only typed", func(t *testing.T) {
		mallory := w.person(ctx, t, identity.User{}, profileEmail("dave@acme.example", profileUnproved))
		dave := w.person(ctx, t, identity.User{})
		given, changed := offers(t, dave, "dave@acme.example", false, false)
		require.NotNil(t, given)
		assert.True(t, changed)
		assert.Empty(t, w.names(ctx, t, mallory))
		assert.Len(t, w.linesAbout(ctx, t, auditVoided, mallory), 1)
	})

	t.Run("one the account has already", func(t *testing.T) {
		for name, how := range map[string]func(*identity.Identifier){
			"and the company gave it":      func(i *identity.Identifier) { i.OfferedByTenantID = acme },
			"and its company switched off": profileState(identity.IdentifierSuspended),
			"only to get it back":          profileRecovery,
		} {
			address := identity.NewID() + "@acme.example"
			erin := w.person(ctx, t, identity.User{}, profileEmail(address, how))
			before := w.names(ctx, t, erin)
			given, changed := offers(t, erin, address, true, true)
			require.NotNil(t, given, name)
			assert.False(t, changed, name)
			assert.Equal(t, before[address], *given, name)
			assert.Equal(t, before, w.names(ctx, t, erin), name)
		}
	})

	t.Run("one the person proved counts by the company's word from now on", func(t *testing.T) {
		address := identity.NewID() + "@acme.example"
		erin := w.person(ctx, t, identity.User{}, profileEmail(address))
		confirmed := w.names(ctx, t, erin)[address]
		confirmed.OfferedByTenantID = acme
		for _, first := range []bool{true, false} {
			given, changed := offers(t, erin, address, true, true)
			require.NotNil(t, given)
			assert.Equal(t, first, changed)
			assert.Equal(t, confirmed, *given, "nothing else of it changes")
		}
	})

	t.Run("one that was the account's in a way that ends with this", func(t *testing.T) {
		for name, how := range map[string]func(*identity.Identifier){
			"typed and never proved":               profileUnproved,
			"offered by the company it was before": namesOffered(beta, true),
		} {
			address := identity.NewID() + "@acme.example"
			finn := w.person(ctx, t, identity.User{}, profileUsername("finn-"+identity.NewID()[:8]))
			before := w.gives(ctx, t, finn, profileEmail(address, how))
			given, changed := offers(t, finn, address, false, false)
			require.NotNil(t, given, name)
			assert.True(t, changed, name)
			assert.NotEqual(t, before, given.ID, name)
			assert.Equal(t, identity.IdentifierOffered, given.State, name)
			assert.Equal(t, acme, given.OfferedByTenantID, name)
			assert.False(t, given.OfferMovesPlace, name)
			assert.Equal(t, identity.IdentifierTakenBack, w.stateOf(ctx, t, before), name)
			assert.Len(t, w.names(ctx, t, finn), 2, name)
		}
	})

	t.Run("the place goes with it once it is proved", func(t *testing.T) {
		gina := w.person(ctx, t, identity.User{}, profileEmail("gina@example.com"))
		w.place(ctx, t, acme, gina, w.names(ctx, t, gina)["gina@example.com"].ID, roleMember)
		given, _ := offers(t, gina, "gina@acme.example", false, true)
		require.NotNil(t, given)
		assert.True(t, given.OfferMovesPlace)
		assert.Empty(t, w.places.moved, "not before")
		_, err := w.adds(ctx, gina, w.email(ctx, t, "gina@acme.example"), identity.ForSignIn)
		require.NoError(t, err)
		assert.Equal(t, []identity.Places{{TenantID: acme, UserID: gina, IdentifierID: given.ID}}, w.places.moved)
	})
}
