package message

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// tellingOwn counts every address nobody verified the domain of as a person's own.
var tellingOwn = ownRule{OwnAddresses: "any", Public: tellingPublic{}.IsPublicEmailDomain}

// tellingPublic knows one domain where anybody can open a mailbox.
type tellingPublic struct{}

func (tellingPublic) IsPublicEmailDomain(emailOrDomain string) bool {
	return emailOrDomain == "mail.example"
}

// Alice's addresses: her own, and the one at Acme that she is in Acme by.
var (
	tellingAtHome = store.Recipient{UserID: "alice", Name: "Alice", IdentifierID: "1", Address: "alice@mail.example", Domain: "mail.example", IsMain: true}
	tellingAtAcme = store.Recipient{UserID: "alice", Name: "Alice", IdentifierID: "2", Address: "alice@acme.example", Domain: "acme.example", ByIt: true, ControlledBy: "acme"}
)

func tellingAddresses(rs []store.Recipient) []string {
	addresses := make([]string, 0, len(rs))
	for _, r := range rs {
		addresses = append(addresses, r.Address)
	}
	return addresses
}

func TestPickHuman(t *testing.T) {
	t.Parallel()
	both := []store.Recipient{tellingAtHome, tellingAtAcme}
	const home, acme, gone = "alice@mail.example", "alice@acme.example", "alice@old.example"
	for name, c := range map[string]struct {
		goesTo identity.GoesTo
		typed  string
		rs     []store.Recipient
		want   []string
	}{
		"a passkey added goes to her own":                      {goesTo: identity.ToOwn, rs: both, want: []string{home}},
		"a thing of her own goes to her own":                   {goesTo: identity.ToHumanOrAdmins, rs: both, want: []string{home}},
		"news of Acme goes to the one there":                   {goesTo: identity.ToPlace, rs: both, want: []string{acme}},
		"a new main address goes to both":                      {goesTo: identity.ToAll, rs: both, want: []string{home, acme}},
		"the address that was removed is told of it":           {goesTo: identity.ToOwn, typed: gone, rs: both, want: []string{home, gone}},
		"the main address that was replaced and went":          {goesTo: identity.ToAll, typed: gone, rs: both, want: []string{home, acme, gone}},
		"a named address she still has is no other one":        {goesTo: identity.ToAll, typed: "Alice+news@acme.example", rs: both, want: []string{home, acme}},
		"a named address of a company she still has adds none": {goesTo: identity.ToOwn, typed: acme, rs: both, want: []string{home}},
		"news of a place never goes to an address that went":   {goesTo: identity.ToPlace, typed: gone, rs: []store.Recipient{tellingAtHome}, want: []string{home}},
		"the last address was removed":                         {goesTo: identity.ToOwn, typed: gone, want: []string{gone}},
		"no address at all":                                    {goesTo: identity.ToAll, want: []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			about := identity.Told{UserID: "alice", Typed: c.typed}
			got, err := pickHuman(identity.MessageKind{GoesTo: c.goesTo}, about, c.rs, tellingOwn)
			require.NoError(t, err)
			assert.Equal(t, c.want, tellingAddresses(got))
			for _, r := range got {
				assert.Equal(t, "alice", r.UserID, "every one of them is hers")
			}
		})
	}

	t.Run("an address that went keeps her name", func(t *testing.T) {
		t.Parallel()
		got, err := pickHuman(identity.MessageKind{GoesTo: identity.ToOwn}, identity.Told{UserID: "alice", Typed: gone}, both, tellingOwn)
		require.NoError(t, err)
		require.Len(t, got, 2)
		assert.Equal(t, store.Recipient{UserID: "alice", Name: "Alice", Address: gone, Domain: "old.example"}, got[1])
	})
	for _, goesTo := range []identity.GoesTo{identity.ToAdmins, identity.ToTyped, identity.ToThat} {
		t.Run("a message that goes to "+string(goesTo)+" is not about one account", func(t *testing.T) {
			t.Parallel()
			_, err := pickHuman(identity.MessageKind{GoesTo: goesTo}, identity.Told{UserID: "alice"}, both, tellingOwn)
			assert.ErrorContains(t, err, string(goesTo))
		})
	}
}

func TestOwnOf(t *testing.T) {
	t.Parallel()
	private := store.Recipient{UserID: "alice", Address: "alice@family.example", Domain: "family.example"}
	atBeta := store.Recipient{UserID: "alice", Address: "alice@beta.example", Domain: "beta.example", ControlledBy: "beta"}
	public := ownRule{OwnAddresses: ownPublicMail, Public: tellingPublic{}.IsPublicEmailDomain}
	for name, c := range map[string]struct {
		rs   []store.Recipient
		own  ownRule
		want []store.Recipient
	}{
		"one of her own and one of a company": {
			rs: []store.Recipient{tellingAtAcme, tellingAtHome}, own: tellingOwn, want: []store.Recipient{tellingAtHome},
		},
		"both are of companies, so both hear": {
			rs: []store.Recipient{tellingAtAcme, atBeta}, own: tellingOwn, want: []store.Recipient{tellingAtAcme, atBeta},
		},
		"a private domain nobody verified counts where any address does": {
			rs: []store.Recipient{private, tellingAtHome}, own: tellingOwn, want: []store.Recipient{private, tellingAtHome},
		},
		"a private domain does not count where only public mail does": {
			rs: []store.Recipient{private, tellingAtHome}, own: public, want: []store.Recipient{tellingAtHome},
		},
		"only a private domain, where only public mail counts": {
			rs: []store.Recipient{private}, own: public, want: []store.Recipient{private},
		},
		"none at all": {own: tellingOwn},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, ownOf(c.rs, c.own))
		})
	}
}

func TestPlaceOf(t *testing.T) {
	t.Parallel()
	left := tellingAtAcme
	left.ByIt = false
	for name, c := range map[string]struct {
		rs    []store.Recipient
		typed string
		want  []store.Recipient
	}{
		"the address of the place and no other": {
			rs: []store.Recipient{tellingAtHome, tellingAtAcme}, want: []store.Recipient{tellingAtAcme},
		},
		"the address of the place, whatever the caller named": {
			rs: []store.Recipient{tellingAtHome, tellingAtAcme}, typed: tellingAtHome.Address, want: []store.Recipient{tellingAtAcme},
		},
		"the place is gone and the caller named its address": {
			rs: []store.Recipient{tellingAtHome, left}, typed: "ALICE@acme.example", want: []store.Recipient{left},
		},
		"the caller named an address she no longer has": {
			rs: []store.Recipient{tellingAtHome, left}, typed: "alice@beta.example", want: []store.Recipient{tellingAtHome},
		},
		"nothing named": {
			rs: []store.Recipient{left, tellingAtHome}, want: []store.Recipient{tellingAtHome},
		},
		"no address": {typed: tellingAtHome.Address},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, placeOf(c.rs, c.typed, tellingOwn))
		})
	}
}

func TestAdminsOf(t *testing.T) {
	t.Parallel()
	bobAtHome := store.Recipient{UserID: "bob", Address: "bob@mail.example", Domain: "mail.example"}
	bobAtAcme := store.Recipient{UserID: "bob", Address: "bob@acme.example", Domain: "acme.example", ByIt: true, ControlledBy: "acme"}
	bobLeft := bobAtAcme
	bobLeft.ByIt = false
	shared := bobAtAcme
	shared.Address = tellingAtAcme.Address

	for name, c := range map[string]struct {
		rs     []store.Recipient
		except string
		want   []string
	}{
		"each at the address of their place": {
			rs: []store.Recipient{tellingAtHome, tellingAtAcme, bobAtAcme, bobAtHome}, want: []string{"alice@acme.example", "bob@acme.example"},
		},
		"one whose address there is gone hears at their own": {
			rs: []store.Recipient{tellingAtHome, tellingAtAcme, bobAtHome, bobLeft}, want: []string{"alice@acme.example", "bob@mail.example"},
		},
		"whoever asked is left out": {
			rs: []store.Recipient{tellingAtHome, tellingAtAcme, bobAtAcme}, except: "alice", want: []string{"bob@acme.example"},
		},
		"whoever asked was the only one": {
			rs: []store.Recipient{tellingAtHome, tellingAtAcme}, except: "alice", want: []string{},
		},
		"two admins read one mailbox": {
			rs: []store.Recipient{tellingAtAcme, shared}, want: []string{"alice@acme.example"},
		},
		"no admin": {want: []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, tellingAddresses(adminsOf(c.rs, c.except, tellingOwn)))
		})
	}
}

func TestEachOnce(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ given, want []string }{
		"one address in two forms": {given: []string{"alice@acme.example", "Alice+x@Acme.example"}, want: []string{"alice@acme.example"}},
		"two addresses":            {given: []string{"alice@acme.example", "bob@acme.example"}, want: []string{"alice@acme.example", "bob@acme.example"}},
		"an empty one":             {given: []string{"", "bob@acme.example", ""}, want: []string{"bob@acme.example"}},
		"the order stays": {
			given: []string{"c@acme.example", "a@acme.example", "c@acme.example", "b@acme.example"},
			want:  []string{"c@acme.example", "a@acme.example", "b@acme.example"},
		},
		"none": {want: []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rs := make([]store.Recipient, 0, len(c.given))
			for _, address := range c.given {
				rs = append(rs, store.Recipient{Address: address})
			}
			assert.Equal(t, c.want, tellingAddresses(eachOnce(rs)))
		})
	}
}

func TestDomainOf(t *testing.T) {
	t.Parallel()
	for address, want := range map[string]string{
		"alice@acme.example":      "acme.example",
		"Alice@Acme.Example":      "acme.example",
		`"a@b"@acme.example`:      "acme.example",
		"alice@bücher.example":    "xn--bcher-kva.example",
		"+15555550123":            "",
		"":                        "",
		"nobody":                  "",
		"alice@googlemail.com":    "gmail.com",
		"alice@mail.acme.example": "mail.acme.example",
	} {
		assert.Equal(t, want, domainOf(address), address)
	}
}

func TestMessageDigest(t *testing.T) {
	t.Parallel()
	secret, other := []byte("one secret of a server in a test"), []byte("another secret of that same test")
	first := messageDigest(secret, "one", "alice@acme.example")

	assert.Len(t, first, 32)
	assert.Equal(t, first, messageDigest(secret, "one", " Alice+news@ACME.example "), "two forms of one address are one")
	assert.NotEqual(t, first, messageDigest(secret, "one", "bob@acme.example"), "two addresses")
	assert.NotEqual(t, first, messageDigest(secret, "two", "alice@acme.example"), "two projects")
	assert.NotEqual(t, first, messageDigest(other, "one", "alice@acme.example"), "two servers")
	assert.NotEqual(t, messageDigest(secret, "one", "+15555550123"), messageDigest(secret, "one", "+15555550124"), "two numbers")
	assert.NotEqual(t, messageDigest(secret, "one", "2@acme.example"), messageDigest(secret, "one2", "@acme.example"),
		"what follows the project never reads as a part of it")
}

// tellingDigests answers as the accounts of a project that keeps digests only.
type tellingDigests struct {
	digests [][]byte
	err     error
}

func (d tellingDigests) Digests(context.Context, string) ([][]byte, error) { return d.digests, d.err }

func TestDigestsOf(t *testing.T) {
	t.Parallel()
	ctx := identity.WithProject(t.Context(), identity.Project{ID: "one"})
	key := []byte("one secret of a server in a test")

	t.Run("a project that keeps addresses has one", func(t *testing.T) {
		t.Parallel()
		s := New(Deps{Digests: tellingDigests{}, Key: key})
		for _, to := range []string{"alice@acme.example", "+15555550123"} {
			got, err := s.digestsOf(ctx, to)
			require.NoError(t, err)
			assert.Equal(t, [][]byte{messageDigest(key, "one", to)}, got)
		}
	})
	t.Run("a project of digests has those of its identifiers, the one in use first", func(t *testing.T) {
		t.Parallel()
		kept := [][]byte{[]byte("under the new key"), []byte("under the old one")}
		s := New(Deps{Digests: tellingDigests{digests: kept}, Key: key})
		got, err := s.digestsOf(ctx, "alice@acme.example")
		require.NoError(t, err)
		assert.Equal(t, kept, got)
	})
	t.Run("a phone's number has the server's own, as nobody reads it as an address", func(t *testing.T) {
		t.Parallel()
		s := New(Deps{Digests: tellingDigests{err: errors.New("this is no address")}, Key: key})
		got, err := s.digestsOf(ctx, "+15555550123")
		require.NoError(t, err)
		assert.Equal(t, [][]byte{messageDigest(key, "one", "+15555550123")}, got)
		other, err := s.digestsOf(ctx, "+15555550124")
		require.NoError(t, err)
		assert.NotEqual(t, got, other)
	})
	t.Run("an error is not taken for a project that keeps addresses", func(t *testing.T) {
		t.Parallel()
		broken := errors.New("the database is away")
		s := New(Deps{Digests: tellingDigests{err: broken}, Key: key})
		_, err := s.digestsOf(ctx, "alice@acme.example")
		require.ErrorIs(t, err, broken)
		assert.NotContains(t, err.Error(), "alice")
	})
}
