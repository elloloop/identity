package account

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// identifiersMail is a message about an account, and the addresses it goes to.
type identifiersMail struct {
	Kind, Which string
	To          []string
}

// identifiersMailer finds out where a message goes as the real one does: at the addresses the account has at that
// moment.
type identifiersMailer struct {
	identity.Teller
	rows *store.Identifiers
	mu   sync.Mutex
	sent []identifiersMail
}

func (m *identifiersMailer) Tell(ctx context.Context, kind string, about identity.Told) error {
	rows, err := m.rows.Of(ctx, about.UserID)
	if err != nil {
		return err
	}
	mail := identifiersMail{Kind: kind, Which: cmp.Or(about.Fields["which"], about.Fields["address"])}
	for _, row := range rows {
		if row.Kind == identity.KindEmail && row.State == identity.IdentifierActive {
			mail.To = append(mail.To, row.Value)
		}
	}
	slices.Sort(mail.To)
	store.After(ctx, func(context.Context) {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.sent = append(m.sent, mail)
	})
	return nil
}

// signsUp makes an account of somebody who comes with a proved address, and returns its id.
func (w *identifiersWorld) signsUp(ctx context.Context, t *testing.T, address string) string {
	t.Helper()
	var id string
	require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error {
		made, err := w.s.Make(ctx, identity.NewAccount{Names: []identity.Name{heldName(address)}})
		if err == nil {
			id = made.ID
		}
		return err
	}))
	return id
}

func TestIdentifiersOfOneHuman(t *testing.T) {
	t.Parallel()
	w, ctx := newIdentifiersWorld(t)
	mailer := &identifiersMailer{rows: w.s.d.Identifiers}
	w.s.d.Teller = mailer
	w.company(ctx, t, "Acme", "acme.example")
	alice := w.signsUp(ctx, t, "alice@example.com")
	home := w.names(ctx, t, alice)["alice@example.com"].ID
	call := w.signedIn(ctx, t, alice, heldCode(home))
	atFirst := len(w.lines(ctx, t, auditLinked))
	require.Equal(t, []string{eventCreated}, w.events.of(alice))

	var ids []string
	for _, name := range []identity.Name{
		identifiersPhone("+15550101"), heldName("alice@acme.example"), namesAtGoogle("10769", ""),
	} {
		w.passes(identifiersMinute)
		ids = append(ids, w.add(call, t, name).ID)
	}
	phone, work, google := ids[0], ids[1], ids[2]
	type shown struct {
		ID, Use, Company string
		Main, Findable   bool
	}
	list := func() []shown {
		listing, err := w.s.Identifiers(call)
		require.NoError(t, err)
		var all []shown
		for _, l := range listing.Identifiers {
			all = append(all, shown{l.ID, l.Use, l.TenantName, l.IsMain, l.Findable})
		}
		return all
	}
	const signIn, recovery = identity.ForSignIn, identity.ForRecovery
	assert.Equal(t, []shown{
		{home, signIn, "", true, false},
		{phone, signIn, "", false, false},
		{work, signIn, "Acme", false, false},
		{google, signIn, "", false, false},
	}, list())
	assert.Empty(t, w.counted(ctx, t, alice), "none is Acme's, as the account had a way of its own")

	require.NoError(t, w.s.UpdateIdentifier(call, work, Changes{Main: new(true)}))
	require.NoError(t, w.s.UpdateIdentifier(call, home, Changes{Use: new(recovery)}))
	require.NoError(t, w.s.UpdateIdentifier(call, phone, Changes{Findable: new(true)}))
	assert.Equal(t, []shown{
		{work, signIn, "Acme", true, false},
		{home, recovery, "", false, false},
		{phone, signIn, "", false, true},
		{google, signIn, "", false, false},
	}, list())

	call = w.signedIn(ctx, t, alice, heldCode(work))
	for _, id := range []string{phone, home, google} {
		require.NoError(t, w.s.RemoveIdentifier(call, id))
	}
	err := w.s.RemoveIdentifier(call, work)
	requireProfileRefusal(t, err, connect.CodeFailedPrecondition, refusal.IdentifierLastWay)
	assert.Equal(t, []shown{{work, signIn, "Acme", true, false}}, list())

	const atHome, atWork = "alice@example.com", "alice@acme.example"
	assert.Equal(t, []identifiersMail{
		{tellWayAdded, "+15550101", []string{atHome}},
		{tellWayAdded, atWork, []string{atHome}},
		{tellWayAdded, "", []string{atWork, atHome}},
		{tellMainChanged, atWork, []string{atWork, atHome}},
		{tellWayRemoved, "+15550101", []string{atWork, atHome}},
		{tellWayRemoved, atHome, []string{atWork, atHome}},
		{tellWayRemoved, "", []string{atWork}},
	}, mailer.sent, "what is added is not told of itself, and what goes is")
	assert.Len(t, w.lines(ctx, t, auditLinked), atFirst+3)
	assert.Len(t, w.lines(ctx, t, auditUnlinked), 3)
	assert.Equal(t, append([]string{eventCreated}, slices.Repeat([]string{eventUpdated}, 3+3+3)...), w.events.of(alice))
	assert.Empty(t, w.waiting.all())
	assert.Equal(t, []identifiersAgain{{alice, whyWaysChanged}, {alice, whyWaysChanged}, {alice, whyWaysChanged}}, w.apps.all())
}

func TestAHeldNameOffersAMerge(t *testing.T) {
	t.Parallel()
	w, ctx := newIdentifiersWorld(t)
	ctx = namesWays(ctx, func(ways *identity.ProjectWays) {
		ways.Allowed = []string{identity.WayEmailCode, identity.WayPasskey}
	})
	w.company(ctx, t, "Acme", "acme.example")
	alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@example.com"), profileEmail("alice@acme.example"))
	w.passkey(ctx, t, alice, "alice's own")
	has := w.names(ctx, t, alice)
	bob := w.person(ctx, t, identity.User{Name: "Bob"}, profileEmail("bob@example.com"))
	call := w.signedIn(ctx, t, bob)

	// refused has Bob add an address of Alice's, and returns the proof with the steps the refusal says are missing.
	refused := func(address string) (proof string, missing identity.Missing) {
		proof = w.proof(call, t, heldName(address))
		_, err := w.s.AddIdentifier(call, proof, "", false)
		requireProfileRefusal(t, err, connect.CodeAlreadyExists, refusal.IdentifierHeld)
		var no *identity.Refusal
		require.ErrorAs(t, err, &no)
		details, is := no.Detail.(*identitypb.IdentifierHeldDetails)
		require.True(t, is)
		assert.Equal(t, proof, details.GetProofId())
		said := []string{err.Error(), details.String()}
		for _, line := range w.logs.All() {
			said = append(said, fmt.Sprint(line.Message, line.ContextMap()))
		}
		for _, words := range said {
			for _, secret := range []string{alice, "Alice", address, has[address].ID} {
				assert.NotContains(t, words, secret)
			}
		}
		assert.Equal(t, []string{"bob@example.com"}, w.values(ctx, t, bob))
		return proof, no.Missing
	}
	_, missing := refused("alice@acme.example")
	assert.Equal(t, identity.Missing{{
		{Way: identity.WayPasskey}, {Way: identity.WayEmailCode, IdentifierID: has["alice@example.com"].ID},
	}}, missing, "Acme can read this address, so it takes a way of Alice's own as well")
	proof, missing := refused("alice@example.com")
	assert.Empty(t, missing, "it is a way of Alice's own")

	// What merges the two accounts takes the proof as this call does, in a transaction of its own.
	takes := func() (proven identity.Proven, err error) {
		err = w.db.InTx(call, func(ctx context.Context) error {
			proven, err = w.proofs.Take(ctx, proof)
			return err
		})
		return proven, err
	}
	address := heldName("alice@example.com")
	proven, err := takes()
	require.NoError(t, err)
	assert.Equal(t, []identity.Name{address}, proven.Names)
	_, err = takes()
	requireProfileRefusal(t, err, connect.CodeNotFound, refusal.ProofNotFound)

	require.NoError(t, w.s.RemoveIdentifier(w.signedIn(ctx, t, alice), has["alice@example.com"].ID))
	assert.Equal(t, bob, w.add(call, t, address).UserID)
	assert.Equal(t, []string{"alice@example.com", "bob@example.com"}, w.values(ctx, t, bob))
	assert.Equal(t, []string{"alice@acme.example"}, w.values(ctx, t, alice))
}

func TestTwoChangesOfOneAccount(t *testing.T) {
	t.Parallel()

	t.Run("the only two ways in go at one moment", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		for turn := range 100 {
			address, number := fmt.Sprintf("alice%02d@example.com", turn), fmt.Sprintf("+155501%02d", turn)
			alice := w.person(ctx, t, identity.User{}, profileEmail(address), profilePhone(number))
			names := w.names(ctx, t, alice)
			ids := []string{names[address].ID, names[number].ID}
			calls := []context.Context{w.signedIn(ctx, t, alice), w.signedIn(ctx, t, alice)}
			var refused []error
			for _, err := range profileAtOnce(len(ids), func(n int) error { return w.s.RemoveIdentifier(calls[n], ids[n]) }) {
				if err != nil {
					refused = append(refused, err)
				}
			}
			require.Len(t, refused, 1, "turn %d", turn)
			requireProfileRefusal(t, refused[0], connect.CodeFailedPrecondition, refusal.IdentifierLastWay)
			require.Len(t, w.values(ctx, t, alice), 1, "turn %d", turn)
		}
	})

	t.Run("a name comes as a company takes its address back", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		// adds has somebody whose session was opened by an address at Acme add a number as Acme takes that address back.
		adds := func(userID, address, number string) error {
			call := w.signedIn(ctx, t, userID, heldCode(w.names(ctx, t, userID)[address].ID))
			proof := w.proof(call, t, identifiersPhone(number))
			did := profileAtOnce(2, func(n int) error {
				if n == 0 {
					return w.leaves(ctx, acme, userID, address)
				}
				_, err := w.s.AddIdentifier(call, proof, "", false)
				return err
			})
			require.NoError(t, did[0])
			if did[1] != nil {
				var refused *identity.Refusal
				require.ErrorAs(t, did[1], &refused)
			}
			return did[1]
		}
		for turn := range 50 {
			atAcme, number := fmt.Sprintf("alice%02d@acme.example", turn), fmt.Sprintf("+155501%02d", turn)
			alice := w.person(ctx, t, identity.User{}, profileEmail(fmt.Sprintf("alice%02d@example.com", turn)), profileEmail(atAcme))
			added := adds(alice, atAcme, number) == nil
			row, there := w.names(ctx, t, alice)[number]
			require.Equal(t, added, there, "turn %d", turn)
			assert.NotContains(t, w.counted(ctx, t, alice), heldWay{door.HeldIdentifier, row.ID}, "it is Alice's own")

			// Bob has nothing but the address at Acme. A number added by that alone goes with it, or never comes.
			atAcme, number = fmt.Sprintf("bob%02d@acme.example", turn), fmt.Sprintf("+155501%02d", turn+50)
			bob := w.person(ctx, t, identity.User{}, profileEmail(atAcme))
			_ = adds(bob, atAcme, number)
			require.True(t, w.gone(ctx, t, bob), "turn %d", turn)
			holder, err := w.s.Holder(ctx, identifiersPhone(number))
			require.NoError(t, err)
			require.Nil(t, holder, "turn %d", turn)
		}
	})
}
