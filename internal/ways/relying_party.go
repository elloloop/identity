package ways

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/elloloop/identity/pkg/passkeys"
)

// choose picks the relying party for a request, or says why there is none. A project with a block of its own never
// falls back to the server's: a passkey made for one is of no use at the other, and a person would see another
// product's name.
func choose(set PartySettings, requestHost string) (p Party, why string) {
	switch set.Source {
	case FromNone:
		return Party{}, "the project has no passkeys"
	case FromHost:
		p = set.Host
		name := cmp.Or(set.Own.Name, p.Name)
		if len(set.Hosts) > 0 {
			entry, ok := set.Hosts[requestHost]
			if !ok {
				return Party{}, "the server has no relying party for this host"
			}
			p = entry
			name = cmp.Or(entry.Name, name)
		}
		p.Name = name
	default:
		if set.OwnFault != "" {
			return Party{}, set.OwnFault
		}
		p = set.Own
		p.Name = cmp.Or(p.Name, p.ID)
	}
	if p.ID == "" || len(p.Origins) == 0 || slices.Contains(p.Origins, "") {
		return Party{}, "the relying party is not complete"
	}
	return p, ""
}

// withoutPasskeys says whether a project chose to have no passkeys, or never set any up. Neither is a fault.
func withoutPasskeys(set PartySettings) bool {
	switch set.Source {
	case FromNone:
		return true
	case FromHost:
		return false
	default:
		return set.Own.ID == "" && strings.Join(set.Own.Origins, "") == ""
	}
}

// mostParties is how many relying parties are kept made. It is more than a server has projects in use.
const mostParties = 1000

// partyCache keeps the service of each relying party that was asked for, as making one parses its addresses anew.
type partyCache struct {
	mu   sync.RWMutex
	made map[string]*passkeys.WebAuthnService
}

// of returns the service of one relying party, which has an origin. One whose settings do not hold is an error, and is
// tried anew the next time.
func (c *partyCache) of(p Party) (*passkeys.WebAuthnService, error) {
	key := partyKey(p)
	c.mu.RLock()
	party := c.made[key]
	c.mu.RUnlock()
	if party != nil {
		return party, nil
	}
	party, err := passkeys.NewWebAuthnService(passkeys.Config{
		RPID: p.ID, RPName: p.Name, Origin: p.Origins[0], AdditionalOrigins: p.Origins[1:],
	})
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	// Settings that change for ever leave a service behind each time, so a full cache starts again empty.
	if c.made == nil || len(c.made) >= mostParties {
		c.made = map[string]*passkeys.WebAuthnService{}
	}
	c.made[key] = party
	return party, nil
}

// partyKey is the same for two relying parties only when they are the same. Each part has its length before it. A
// setting that changes gives another key, so nobody has to tell the cache that it did.
func partyKey(p Party) string {
	var key strings.Builder
	for _, part := range append([]string{p.ID, p.Name}, p.Origins...) {
		key.WriteString(strconv.Itoa(len(part)) + ":" + part)
	}
	return key.String()
}
