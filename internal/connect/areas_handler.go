package connect

import "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"

// keptCalls holds the handler whose calls go on as they are one level down, so that a call an area answers is the
// area's, although that handler has a method for it too.
type keptCalls struct{ *IdentityHandler }

// areasHandler answers the whole contract: a call an area serves by the area, and every other one by the handler that
// goes on. A call neither has is Unimplemented.
type areasHandler struct {
	accountCalls
	appsCalls
	attachCalls
	connectionCalls
	directoryCalls
	familyCalls
	gateCalls
	memberCalls
	mergingCalls
	messageCalls
	nonHumanCalls
	olderCalls
	programCalls
	proofCalls
	sessionCalls
	settingsCalls
	tenantCalls
	wordsCalls
	keptCalls
}

// NewAreasHandler returns the handler of the contract over the areas. kept answers the calls no area takes.
func NewAreasHandler(a Areas, kept *IdentityHandler) identityv1connect.IdentityServiceHandler {
	calls := newAreaCalls(a)
	return areasHandler{
		accountCalls:    calls.accountCalls,
		appsCalls:       calls.appsCalls,
		attachCalls:     calls.attachCalls,
		connectionCalls: calls.connectionCalls,
		directoryCalls:  calls.directoryCalls,
		familyCalls:     calls.familyCalls,
		gateCalls:       calls.gateCalls,
		memberCalls:     calls.memberCalls,
		mergingCalls:    calls.mergingCalls,
		messageCalls:    calls.messageCalls,
		nonHumanCalls:   calls.nonHumanCalls,
		olderCalls:      calls.olderCalls,
		programCalls:    calls.programCalls,
		proofCalls:      calls.proofCalls,
		sessionCalls:    calls.sessionCalls,
		settingsCalls:   calls.settingsCalls,
		tenantCalls:     calls.tenantCalls,
		wordsCalls:      calls.wordsCalls,
		keptCalls:       keptCalls{kept},
	}
}
