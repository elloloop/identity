package account

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

// requireNamesOneWon checks that one of many calls for the same name got it, and that all others were told that somebody
// has it. It returns which one did.
func requireNamesOneWon(t *testing.T, errs []error) int {
	t.Helper()
	won := slices.Index(errs, nil)
	require.GreaterOrEqual(t, won, 0, "nobody got it: %v", errs)
	for n, err := range errs {
		if n != won {
			requireNamesHeld(t, err)
		}
	}
	return won
}

func TestOneNameHasOneHolder(t *testing.T) {
	t.Parallel()
	const callers = 50
	w, ctx := newNamesWorld(t)

	for kind, names := range map[string][2]identity.Name{
		"an address":               {w.email(ctx, t, "alice@example.com"), w.email(ctx, t, "bob@acme.example")},
		"a number":                 {w.typed(ctx, t, identity.KindPhone, "+15550100"), w.typed(ctx, t, identity.KindPhone, "+15550101")},
		"a username":               {w.typed(ctx, t, identity.KindUsername, "alice"), w.typed(ctx, t, identity.KindUsername, "bob")},
		"an account at a provider": {namesAtGoogle("1001", "alice@example.com"), namesAtGoogle("1002", "")},
	} {
		t.Run(kind, func(t *testing.T) {
			before := w.accounts(ctx, t)
			holders := make([]string, callers)
			won := requireNamesOneWon(t, profileAtOnce(callers, func(n int) error {
				made, err := w.makes(ctx, identity.NewAccount{Names: names[:1]})
				if err == nil {
					holders[n] = made.ID
				}
				return err
			}))
			assert.Equal(t, before+1, w.accounts(ctx, t), "of all the others nothing is left")
			assert.Equal(t, holders[won], w.holderOf(ctx, t, names[0]))

			// Every second one has an account already, and adds the name to it.
			for n := 1; n < callers; n += 2 {
				holders[n] = w.person(ctx, t, identity.User{})
			}
			before = w.accounts(ctx, t)
			won = requireNamesOneWon(t, profileAtOnce(callers, func(n int) error {
				if n%2 == 1 {
					_, err := w.adds(ctx, holders[n], names[1], identity.ForSignIn)
					return err
				}
				made, err := w.makes(ctx, identity.NewAccount{Names: names[1:]})
				if err == nil {
					holders[n] = made.ID
				}
				return err
			}))
			assert.Equal(t, holders[won], w.holderOf(ctx, t, names[1]))
			assert.Equal(t, before+1-won%2, w.accounts(ctx, t))
			for n := 1; n < callers; n += 2 {
				if n != won {
					assert.Empty(t, w.names(ctx, t, holders[n]))
				}
			}
		})
	}

	digested := namesDigested(ctx)
	// live counts the accounts that have an address under any key there was.
	live := func(t *testing.T, address string) int {
		t.Helper()
		var values []string
		for version := range w.keys.newest {
			values = append(values, namesDigest(version+1, address))
		}
		return profileRead[int](ctx, t, w.db,
			`SELECT count(*) FROM identifiers WHERE project_id = $1 AND state <> 'taken_back' AND value = ANY($2)`,
			identity.ProjectOf(ctx).ID, values)
	}

	t.Run("a digest, with a new key after the first half", func(t *testing.T) {
		const address = "carol@acme.example"
		carol := w.email(digested, t, address)
		holders := make([]string, callers/2)
		makes := func(n int) error {
			made, err := w.makes(digested, identity.NewAccount{Names: []identity.Name{carol}})
			if err == nil {
				holders[n] = made.ID
			}
			return err
		}
		holder := holders[requireNamesOneWon(t, profileAtOnce(len(holders), makes))]
		require.Contains(t, w.names(ctx, t, holder), namesDigest(1, address))

		w.keys.add()
		won := requireNamesOneWon(t, profileAtOnce(len(holders), func(n int) error {
			if n > 0 {
				return makes(n)
			}
			_, err := w.adds(digested, holder, carol, identity.ForSignIn)
			return err
		}))
		assert.Zero(t, won, "only who has it proves it again")
		assert.Equal(t, holder, w.holderOf(digested, t, carol))
		assert.Equal(t, 1, live(t, address))
		names := w.names(ctx, t, holder)
		require.Len(t, names, 1)
		assert.EqualValues(t, 2, names[namesDigest(2, address)].ValueKeyVersion)
	})

	t.Run("a digest, with a new key while they all ask", func(t *testing.T) {
		const address = "dave@acme.example"
		dave := w.email(digested, t, address)
		// The key from before stays a live one, so nobody has to try again.
		w.keys.oldest, w.keys.newest = 1, 1
		requireNamesOneWon(t, profileAtOnce(callers, func(n int) error {
			if n == callers/2 {
				w.keys.add()
			}
			_, err := w.makes(digested, identity.NewAccount{Names: []identity.Name{dave}})
			return err
		}))
		assert.Equal(t, 1, live(t, address))
	})
}

func TestAnUnprovedAddressGivesWay(t *testing.T) {
	t.Parallel()
	w, ctx := newNamesWorld(t)
	address, phone := w.email(ctx, t, "alice@example.com"), w.typed(ctx, t, identity.KindPhone, "+15550100")

	mallory, err := w.makes(ctx, identity.NewAccount{
		Names: []identity.Name{address}, PasswordHash: passwordsHashed(t, passwordsFirst), Unproved: true,
	})
	require.NoError(t, err)
	typed := w.names(ctx, t, mallory.ID)["alice@example.com"].ID
	_, err = w.adds(ctx, mallory.ID, phone, identity.ForSignIn)
	require.NoError(t, err)
	require.Equal(t, mallory.ID, w.holderOf(ctx, t, address))
	require.Equal(t, "alice@example.com", w.mainOf(ctx, t, mallory.ID))

	w.passes(profileDay)
	alice, err := w.makes(ctx, identity.NewAccount{Names: []identity.Name{address}})
	require.NoError(t, err)
	require.NotEqual(t, mallory.ID, alice.ID)
	assert.True(t, alice.EmailVerified)
	assert.Equal(t, alice.ID, w.holderOf(ctx, t, address))
	assert.Equal(t, mallory.ID, w.holderOf(ctx, t, phone), "the number opens the account it was added to, and no other")
	names := w.names(ctx, t, alice.ID)
	assert.Len(t, names, 1)
	assert.Contains(t, names, "alice@example.com")
	has, err := w.s.CheckPassword(ctx, alice.ID, passwordsFirst)
	require.NoError(t, err)
	assert.False(t, has, "nobody's password came with the address")
	once, err := w.s.Once(ctx, address)
	require.NoError(t, err)
	assert.Empty(t, once, "who only typed an address never had it")

	left := w.account(ctx, t, mallory.ID)
	assert.Equal(t, identity.StatusActive, left.Status)
	assert.Empty(t, left.Email)
	assert.Equal(t, "+15550100", left.PhoneNumber)
	assert.Equal(t, "+15550100", w.mainOf(ctx, t, mallory.ID))
	has, err = w.s.CheckPassword(ctx, mallory.ID, passwordsFirst)
	require.NoError(t, err)
	assert.True(t, has, "their own account keeps what is theirs")
	assert.Equal(t, identity.IdentifierTakenBack, w.stateOf(ctx, t, typed))
	assert.Equal(t, []string{typed}, w.ended.read(&w.ended.unproved), "sessions that only the address opened are over")

	lines := w.linesAbout(ctx, t, auditVoided, mallory.ID)
	require.Len(t, lines, 1)
	assert.JSONEq(t, `{"kind":"email"}`, string(lines[0].Details))
	assert.Empty(t, w.linesAbout(ctx, t, auditVoided, alice.ID))
}

func TestADigestIsAllThatIsKept(t *testing.T) {
	t.Parallel()
	const (
		mailbox = "namesdigestonly" // No other test has it, as all of them write into one database.
		work    = mailbox + "@acme.example"
		own     = "Alice+digest@example.com"
	)
	w, ctx := newNamesWorld(t)
	ctx = namesDigested(ctx)
	w.company(ctx, t, "Acme", "acme.example")

	alice, err := w.makes(ctx, identity.NewAccount{
		Names: []identity.Name{w.email(ctx, t, work)}, Profile: identity.Profile{Name: "Alice"}, PasswordHash: "a hash",
	})
	require.NoError(t, err)
	_, err = w.adds(ctx, alice.ID, w.email(ctx, t, own), identity.ForSignIn)
	require.NoError(t, err)
	found, err := w.s.LookupUsers(profileCredential(ctx, "a directory reader"), []string{work, own}, "")
	require.NoError(t, err)
	require.Len(t, found, 2)
	for _, one := range found {
		assert.Equal(t, alice.ID, one.User.ID)
	}
	_, refused := w.makes(ctx, identity.NewAccount{Names: []identity.Name{w.email(ctx, t, work)}})
	requireNamesHeld(t, refused)
	exported, err := w.s.Export(w.as(ctx, alice.ID))
	require.NoError(t, err)
	export, err := json.Marshal(exported)
	require.NoError(t, err)

	assert.Equal(t, alice.ID, w.holderOf(ctx, t, w.email(ctx, t, work)))
	assert.Equal(t, alice.ID, w.holderOf(ctx, t, w.email(ctx, t, own)))
	names := w.names(ctx, t, alice.ID)
	require.Len(t, names, 2)
	assert.Empty(t, names[namesDigest(1, work)].Address)
	assert.Equal(t, "acme.example", names[namesDigest(1, work)].Domain, "its company is still known")
	assert.Equal(t, "alice+digest@example.com", names["alice@example.com"].Address)

	rows, err := w.db.Query(ctx, `
		SELECT table_name::text FROM information_schema.tables
		WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'`)
	require.NoError(t, err)
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	require.Contains(t, tables, "identifiers")
	holds := func(table, text string) bool {
		return profileRead[bool](ctx, t, w.db, `
			SELECT EXISTS (SELECT 1 FROM `+pgx.Identifier{table}.Sanitize()+` AS whole_row
				WHERE strpos(lower(whole_row::text), $1) > 0)`, text)
	}
	for _, table := range tables {
		assert.False(t, holds(table, mailbox), table)
		assert.False(t, holds(table, hex.EncodeToString([]byte(mailbox))), "%s, as bytes", table)
	}
	assert.True(t, holds("identifiers", "alice+digest@example.com"), "one's own address is kept as it was typed")

	assert.Contains(t, string(export), "alice+digest@example.com")
	for what, text := range map[string]string{
		"the export":   string(export),
		"the refusal":  refused.Error(),
		"the log":      fmt.Sprintf("%+v", w.logs.All()),
		"the events":   fmt.Sprintf("%+v", w.eventsAbout(alice.ID)),
		"the messages": fmt.Sprintf("%+v", w.teller.of(tellWayAdded, alice.ID)),
	} {
		assert.NotContains(t, text, mailbox, what)
	}
}
