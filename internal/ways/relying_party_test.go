package ways

import (
	"strconv"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/pkg/passkeys"
)

func TestChoose(t *testing.T) {
	t.Parallel()
	own := Party{ID: "acme.example", Name: "Acme", Origins: []string{"https://login.acme.example"}}
	server := Party{ID: "example.com", Name: "Example", Origins: []string{"https://example.com"}}
	beta := Party{ID: "beta.example", Origins: []string{"https://beta.example", "https://www.beta.example"}}
	gamma := Party{ID: "gamma.example", Name: "Gamma", Origins: []string{"https://gamma.example"}}
	table := map[string]Party{"beta.example": beta, "gamma.example": gamma}
	named := func(p Party, name string) Party {
		p.Name = name
		return p
	}

	for _, tc := range []struct {
		name string
		set  PartySettings
		host string
		want Party
		why  string
	}{
		{name: "the project's own", set: PartySettings{Source: FromProject, Own: own, Hosts: table, Host: server}, host: "beta.example", want: own},
		{
			name: "the project's own with a fault",
			set:  PartySettings{Source: FromProject, Own: own, OwnFault: "its domain is not verified", Hosts: table, Host: server}, host: "beta.example",
			why: "its domain is not verified",
		},
		{name: "the project's own without a name", set: PartySettings{Source: FromProject, Own: named(own, "")}, want: named(own, "acme.example")},
		{name: "a project without a source", set: PartySettings{Own: own, Host: server}, want: own},
		{name: "none", set: PartySettings{Source: FromNone, Own: own, Hosts: table, Host: server}, host: "beta.example", why: "the project has no passkeys"},
		{name: "the server's one", set: PartySettings{Source: FromHost, Host: server}, host: "beta.example", want: server},
		{
			name: "the server's one and a fault of the block that is not used",
			set:  PartySettings{Source: FromHost, OwnFault: "it is not complete", Host: server}, want: server,
		},
		{name: "the table with the host", set: PartySettings{Source: FromHost, Hosts: table, Host: server}, host: "beta.example", want: named(beta, "Example")},
		{
			name: "the table without the host", set: PartySettings{Source: FromHost, Hosts: table, Host: server}, host: "delta.example",
			why: "the server has no relying party for this host",
		},
		{
			name: "the table and a request with no host", set: PartySettings{Source: FromHost, Hosts: table, Host: server},
			why: "the server has no relying party for this host",
		},
		{name: "the project's name with the server's one", set: PartySettings{Source: FromHost, Own: Party{Name: "Acme"}, Host: server}, want: named(server, "Acme")},
		{
			name: "the project's name with an entry that has none",
			set:  PartySettings{Source: FromHost, Own: Party{Name: "Acme"}, Hosts: table, Host: server}, host: "beta.example", want: named(beta, "Acme"),
		},
		{
			name: "an entry with a name of its own",
			set:  PartySettings{Source: FromHost, Own: Party{Name: "Acme"}, Hosts: table, Host: server}, host: "gamma.example", want: gamma,
		},
		{name: "no id", set: PartySettings{Source: FromHost, Host: Party{Origins: server.Origins}}, why: "the relying party is not complete"},
		{name: "no origin", set: PartySettings{Source: FromHost, Host: Party{ID: "example.com"}}, why: "the relying party is not complete"},
		{
			name: "an empty origin", set: PartySettings{Source: FromHost, Host: Party{ID: "example.com", Origins: []string{""}}},
			why: "the relying party is not complete",
		},
		{name: "no block at all", set: PartySettings{Source: FromProject, Host: server}, why: "the relying party is not complete"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, why := choose(tc.set, tc.host)
			assert.Equal(t, tc.why, why)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestWithoutPasskeys(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		set  PartySettings
		want bool
	}{
		{name: "it chose none", set: PartySettings{Source: FromNone, Own: Party{ID: "acme.example"}}, want: true},
		{name: "it never set any up", set: PartySettings{Source: FromProject, OwnFault: "it is not complete"}, want: true},
		{name: "it set a name alone", set: PartySettings{Source: FromProject, Own: Party{Name: "Acme", Origins: []string{""}}}, want: true},
		{name: "half a block", set: PartySettings{Source: FromProject, Own: Party{ID: "acme.example"}}},
		{name: "the other half", set: PartySettings{Source: FromProject, Own: Party{Origins: []string{"https://acme.example"}}}},
		{name: "the server's", set: PartySettings{Source: FromHost}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, withoutPasskeys(tc.set))
		})
	}
}

func TestPartyCache(t *testing.T) {
	t.Parallel()
	acme := Party{ID: "acme.example", Name: "Acme", Origins: []string{"https://acme.example"}}
	of := func(t *testing.T, c *partyCache, p Party) *passkeys.WebAuthnService {
		t.Helper()
		party, err := c.of(p)
		require.NoError(t, err)
		require.NotNil(t, party)
		return party
	}

	t.Run("the same twice", func(t *testing.T) {
		t.Parallel()
		c := &partyCache{}
		first := of(t, c, acme)
		same := Party{ID: "acme.example", Name: "Acme", Origins: []string{"https://acme.example"}}
		assert.Same(t, first, of(t, c, same))
	})
	t.Run("anything else is another", func(t *testing.T) {
		t.Parallel()
		c := &partyCache{}
		first := of(t, c, acme)
		for name, p := range map[string]Party{
			"another name":       {ID: "acme.example", Name: "Beta", Origins: acme.Origins},
			"another origin":     {ID: "acme.example", Name: "Acme", Origins: []string{"https://www.acme.example"}},
			"one origin more":    {ID: "acme.example", Name: "Acme", Origins: []string{"https://acme.example", "https://www.acme.example"}},
			"another id":         {ID: "login.acme.example", Name: "Acme", Origins: acme.Origins},
			"no name of its own": {ID: "acme.example", Origins: acme.Origins},
		} {
			assert.NotSame(t, first, of(t, c, p), name)
		}
		assert.Same(t, first, of(t, c, acme), "and the first is still kept")
	})
	t.Run("parts that run into each other", func(t *testing.T) {
		t.Parallel()
		assert.NotEqual(t, partyKey(Party{ID: "a", Name: "bc"}), partyKey(Party{ID: "ab", Name: "c"}))
		assert.NotEqual(t, partyKey(Party{ID: "a", Name: "1:b"}), partyKey(Party{ID: "a", Origins: []string{"b"}}))
	})
	t.Run("an error is not kept", func(t *testing.T) {
		t.Parallel()
		c := &partyCache{}
		for range 2 {
			party, err := c.of(Party{ID: "https://acme.example", Name: "Acme", Origins: []string{"https://acme.example"}})
			require.Error(t, err)
			assert.Nil(t, party)
		}
		assert.Empty(t, c.made)
	})
	t.Run("many at once", func(t *testing.T) {
		t.Parallel()
		c := &partyCache{}
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range 40 {
			wg.Go(func() {
				<-start
				p := acme
				p.Name += strconv.Itoa(i % 4)
				party, err := c.of(p)
				assert.NoError(t, err)
				assert.NotNil(t, party)
			})
		}
		close(start)
		wg.Wait()
		assert.Len(t, c.made, 4)
	})
	t.Run("it never holds more than its limit", func(t *testing.T) {
		t.Parallel()
		c := &partyCache{}
		for i := range mostParties + 10 {
			p := acme
			p.Name = strconv.Itoa(i)
			of(t, c, p)
			require.LessOrEqual(t, len(c.made), mostParties)
		}
		assert.Len(t, c.made, 10, "a full one starts again empty")
	})
}
