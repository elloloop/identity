package door

import (
	"slices"
	"strings"

	"github.com/elloloop/identity/internal/identity"
)

// attachedStands says whether a phone or an address an admin attached lets its person in at this company now. It
// opens nothing anywhere else.
//
// It stands for the address they belong by, so the address part of the rule is met, and a second step is still asked
// for. The company's rule has to allow the kind and its door has to take a code to one. One that went unused for too
// long stands for nothing, and neither does an address on a domain that some company has verified, or one that the
// project does not count as a person's own any more.
func attachedStands(v identity.Visitor, rule identity.DoorRule, loginID string) bool {
	login := attachedAmong(v.Attached, loginID)
	if login == nil || login.TenantID != v.Membership.TenantID || v.ControlledBy[login.ID] != "" {
		return false
	}
	var allowed bool
	var way string
	switch login.Kind {
	case identity.KindPhone:
		allowed, way = v.Rule.AttachedPhonesAllowed, identity.WayPhoneCode
	case identity.KindEmail:
		domain := login.Value[strings.LastIndex(login.Value, "@")+1:]
		allowed, way = v.Rule.AttachedAddressesAllowed && ownDomain(v, domain, login.ID), identity.WayEmailCode
	}
	return allowed && slices.Contains(rule.Ways, way) && v.NowMs < login.StopsAtMs(v.Project.AttachedUnusedDays)
}

// attachedAmong finds an attached login by its id, or returns nil. An empty id names none.
func attachedAmong(logins []identity.AttachedLogin, id string) *identity.AttachedLogin {
	for n := range logins {
		if id != "" && logins[n].ID == id {
			return &logins[n]
		}
	}
	return nil
}
