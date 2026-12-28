package connect

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/nonhuman"
)

// nonHumanCallsRecorded is one call as an app sends it that was built before identities had companies, and what it was
// answered then. Names such as <reports> stand for what is another each time.
type nonHumanCallsRecorded struct {
	call string
	// who calls. It is empty for a program, which sends an assertion and no token.
	who string
	// listed is the action as the setting of a project names it. A call that only reads has none, and neither has one that
	// there is no console's call of.
	listed nonhuman.Action
	// before is what has to be there first.
	before func(t *testing.T, w *nonHumanCallsWorld)
	asks   string
	// answers is the answer in JSON.
	answers string
	// wrong is a request that is refused with code after the good one went through. Not every call has one.
	wrong string
	code  connect.Code
}

// prepare adds what has to be there first.
func (one nonHumanCallsRecorded) prepare(t *testing.T, w *nonHumanCallsWorld) {
	t.Helper()
	if one.before != nil {
		one.before(t, w)
	}
}

// nonHumanCallsWay is one of the three ways to ask for the same action: who does, what their call of it is called, and
// what is around the request.
type nonHumanCallsWay struct {
	who    string
	called func(own string) string
	around func(request string) string
}

// nonHumanCallsWays are the owner's, the console's and the operator's.
func nonHumanCallsWays() []nonHumanCallsWay {
	as := func(same string) string { return same }
	inProject := func(request string) string { return `{"projectId":"<project>","request":` + request + `}` }
	return []nonHumanCallsWay{
		{who: "alice", called: as, around: as},
		{who: "olivia", around: inProject, called: func(own string) string {
			return strings.Replace(own, "NonHuman", "ProjectNonHuman", 1)
		}},
		{who: "oscar", around: inProject, called: func(own string) string { return "Admin" + own }},
	}
}

// of is an action as it is asked for this way. In the answer, <caller> is who asked.
func (way nonHumanCallsWay) of(action nonHumanCallsRecorded) nonHumanCallsRecorded {
	action.call, action.who, action.asks = way.called(action.call), way.who, way.around(action.asks)
	action.answers = strings.ReplaceAll(action.answers, "<caller>", "<"+way.who+">")
	if action.wrong != "" {
		action.wrong = way.around(action.wrong)
	}
	return action
}

// nonHumanCallsShown is an identity in an answer, with more about it.
func nonHumanCallsShown(id, name, role, more string) string {
	return `{"id":"` + id + `","name":"` + name + `","role":"` + role + `","effectiveRole":"` + role + `",` + more +
		`,"kind":"USER_KIND_NON_HUMAN","status":"USER_STATUS_ACTIVE","createdAt":"<time>","updatedAt":"<time>"}`
}

// nonHumanCallsReports is Reports in an answer, as alice has it and nobody changed it.
func nonHumanCallsReports() string {
	return nonHumanCallsShown("<reports>", "Reports", "member", `"ownerUserId":"<alice>"`)
}

// nonHumanCallsEveryKey is what each key in an answer has.
const nonHumanCallsEveryKey = `"nonHumanIdentityId":"<reports>","algorithm":"KEY_ALGORITHM_ED25519","createdAt":"<time>","expiresAt":"<time>"`

// nonHumanCallsHadKey is the key Reports has, in an answer.
func nonHumanCallsHadKey(more string) string {
	return `{"keyId":"<key>","name":"runtime","publicKey":"<public key>","fingerprint":"<fingerprint>","createdBy":"<alice>",` +
		nonHumanCallsEveryKey + more + `}`
}

// nonHumanCallsNextKey is the key that is added to Reports, in an answer.
func nonHumanCallsNextKey(addedBy string) string {
	return `{"keyId":"<id>","name":"next","publicKey":"<new key>","fingerprint":"<new fingerprint>","createdBy":"` + addedBy + `",` +
		nonHumanCallsEveryKey + `}`
}

// nonHumanCallsOpen is a session of Reports in an answer.
func nonHumanCallsOpen(sid string) string {
	return `{"sessionId":"` + sid + `","keyId":"<key>","ipAddress":"192.0.2.7","userAgent":"reports/2.1","createdAt":"<time>",` +
		`"renewedAt":"<time>","idleExpiresAt":"<time>","expiresAt":"<time>"}`
}

// nonHumanCallsGranted is what a program gets for a session.
func nonHumanCallsGranted(sid string) string {
	return `{"token":{"accessToken":"` + nonHumanCallsTokenOf(sid) + `","expiresIn":300,"tokenType":"Bearer","sessionId":"` + sid + `",` +
		`"idleExpiresAt":"<time>","sessionExpiresAt":"<time>"}}`
}

// nonHumanCallsThreeWays are the actions that have three calls each, as their owner asks for them.
func nonHumanCallsThreeWays() []nonHumanCallsRecorded {
	return []nonHumanCallsRecorded{
		{
			call: "CreateNonHumanIdentity", listed: nonhuman.ActionCreate,
			asks: `{"name":"Invoices","avatarUrl":"https://acme.example/invoices.png","ownerUserId":"<alice>","clientRequestId":"<request>"}`,
			answers: `{"nonHumanIdentity":` + nonHumanCallsShown("<id>", "Invoices", "member",
				`"ownerUserId":"<alice>","avatarUrl":"https://acme.example/invoices.png"`) + `}`,
			wrong: `{"name":"Payroll","ownerUserId":"<alice>","clientRequestId":"<request>"}`,
			code:  connect.CodeAlreadyExists,
		},
		{
			call: "UpdateNonHumanIdentity", listed: nonhuman.ActionUpdate,
			asks: `{"nonHumanIdentityId":"<reports>","name":"Payroll","avatarUrl":"https://acme.example/payroll.png"}`,
			answers: `{"nonHumanIdentity":` + nonHumanCallsShown("<reports>", "Payroll", "member",
				`"ownerUserId":"<alice>","avatarUrl":"https://acme.example/payroll.png"`) + `}`,
			wrong: `{"nonHumanIdentityId":"<reports>","avatarUrl":"https://acme.example/payroll.png"}`,
			code:  connect.CodeInvalidArgument,
		},
		{
			call: "DeactivateNonHumanIdentity", listed: nonhuman.ActionDeactivate,
			asks: `{"nonHumanIdentityId":"<reports>","reason":"a leak"}`, answers: `{}`,
			wrong: `{"reason":"a leak"}`, code: connect.CodeInvalidArgument,
		},
		{
			call: "ReactivateNonHumanIdentity", listed: nonhuman.ActionReactivate,
			before: func(t *testing.T, w *nonHumanCallsWorld) {
				t.Helper()
				w.b.suspended(w.product, t, w.names["<reports>"], identity.NonHumanIdentityAuthorityOwner)
			},
			asks: `{"nonHumanIdentityId":"<reports>"}`, answers: `{}`,
			wrong: `{"nonHumanIdentityId":"<reports>"}`, code: connect.CodeFailedPrecondition,
		},
		{
			call: "DeleteNonHumanIdentity", listed: nonhuman.ActionDelete,
			asks: `{"nonHumanIdentityId":"<reports>"}`, answers: `{}`,
			wrong: `{}`, code: connect.CodeInvalidArgument,
		},
		{
			call: "TransferNonHumanIdentity", listed: nonhuman.ActionTransfer,
			asks: `{"nonHumanIdentityId":"<reports>","newOwnerUserId":"<bob>"}`,
			answers: `{"nonHumanIdentity":` + nonHumanCallsShown("<reports>", "Reports", "member",
				`"ownerUserId":"<alice>","pendingOwnerUserId":"<bob>"`) + `}`,
			wrong: `{"nonHumanIdentityId":"<reports>"}`, code: connect.CodeInvalidArgument,
		},
		{
			call: "AddNonHumanIdentityKey", listed: nonhuman.ActionAddKey,
			asks:    `{"nonHumanIdentityId":"<reports>","name":"next","algorithm":"KEY_ALGORITHM_ED25519","publicKey":"<new key>"}`,
			answers: `{"key":` + nonHumanCallsNextKey("<caller>") + `}`,
			wrong:   `{"nonHumanIdentityId":"<reports>","name":"next","publicKey":"<new key>"}`, code: connect.CodeInvalidArgument,
		},
		{
			call: "ListNonHumanIdentityKeys",
			asks: `{"nonHumanIdentityId":"<reports>"}`, answers: `{"keys":[` + nonHumanCallsHadKey("") + `]}`,
		},
		{
			call: "RevokeNonHumanIdentityKey", listed: nonhuman.ActionRevokeKey,
			asks: `{"nonHumanIdentityId":"<reports>","keyId":"<key>","reason":"NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_COMPROMISED"}`,
			answers: `{"key":` + nonHumanCallsHadKey(
				`,"revokedAt":"<time>","revocationReason":"NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_COMPROMISED"`) + `}`,
			wrong: `{"nonHumanIdentityId":"<reports>","keyId":"<key>","reason":"NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_EXPIRED"}`,
			code:  connect.CodeInvalidArgument,
		},
		{
			call:    "ListNonHumanIdentitySessions",
			asks:    `{"nonHumanIdentityId":"<reports>"}`,
			answers: `{"sessions":[` + nonHumanCallsOpen("<session>") + `,` + nonHumanCallsOpen("<older session>") + `]}`,
		},
		{
			call: "RevokeNonHumanIdentitySessions", listed: nonhuman.ActionRevokeSessions,
			asks: `{"nonHumanIdentityId":"<reports>","sessionId":"<session>"}`, answers: `{"revoked":1}`,
			wrong: `{"sessionId":"<session>"}`, code: connect.CodeInvalidArgument,
		},
		{
			call: "SetNonHumanIdentityRole", listed: nonhuman.ActionSetRole,
			asks:    `{"nonHumanIdentityId":"<reports>","role":"admin"}`,
			answers: `{"nonHumanIdentity":` + nonHumanCallsShown("<reports>", "Reports", "admin", `"ownerUserId":"<alice>"`) + `}`,
			wrong:   `{"nonHumanIdentityId":"<reports>","role":"king"}`, code: connect.CodeInvalidArgument,
		},
		{
			call: "SetNonHumanIdentityAllowedNetworks", listed: nonhuman.ActionSetNetworks,
			asks: `{"nonHumanIdentityId":"<reports>","allowedNetworks":["192.0.2.0/24"]}`,
			answers: `{"nonHumanIdentity":` + nonHumanCallsShown("<reports>", "Reports", "member",
				`"ownerUserId":"<alice>","allowedNetworks":["192.0.2.0/24"]`) + `}`,
			wrong: `{"nonHumanIdentityId":"<reports>","allowedNetworks":["not a block"]}`, code: connect.CodeInvalidArgument,
		},
		{
			call: "SuspendNonHumanIdentities", listed: nonhuman.ActionSuspendAll,
			asks: `{"ownerUserId":"<alice>","reason":"a leak"}`, answers: `{"nonHumanIdentityIds":["<reports>"]}`,
			wrong: `{"reason":"a leak"}`, code: connect.CodeInvalidArgument,
		},
	}
}

// nonHumanCallsOneWay are the calls that are the only one of their kind, or have no more than two.
func nonHumanCallsOneWay() []nonHumanCallsRecorded {
	offered := func(t *testing.T, w *nonHumanCallsWorld) { t.Helper(); w.offers(t) }
	founded := func(t *testing.T, w *nonHumanCallsWorld) { t.Helper(); w.founds(t) }
	const (
		reports   = `{"nonHumanIdentityId":"<reports>"}`
		none      = `{}`
		signed    = `{"assertion":"<assertion>"}`
		itsPlace  = `{"tenantId":"<acme>","nonHumanIdentityId":"<reports>"}`
		joined    = `{"membership":{"id":"<id>","tenantId":"<acme>","userId":"<reports>","source":"added","role":"member","status":"active","createdAt":"<time>","updatedAt":"<time>"}}`
		inProject = `{"projectId":"<project>","nonHumanIdentityId":"<reports>"}`
		noneInIt  = `{"projectId":"<project>"}`
	)
	one := `{"nonHumanIdentity":` + nonHumanCallsReports() + `}`
	return []nonHumanCallsRecorded{
		{call: "ListNonHumanIdentities", who: "alice", asks: none, answers: `{"nonHumanIdentities":[` + nonHumanCallsReports() + `]}`},
		{
			call: "ListIncomingNonHumanIdentityTransfers", who: "bob", before: offered, asks: none,
			answers: `{"nonHumanIdentities":[` + nonHumanCallsShown("<reports>", "Reports", "member",
				`"ownerUserId":"<alice>","pendingOwnerUserId":"<bob>"`) + `]}`,
		},
		{
			call: "AcceptNonHumanIdentityTransfer", who: "bob", before: offered, asks: reports,
			answers: `{"nonHumanIdentity":` + nonHumanCallsShown("<reports>", "Reports", "member", `"ownerUserId":"<bob>"`) + `}`,
			wrong:   none, code: connect.CodeInvalidArgument,
		},
		{
			call: "DeclineNonHumanIdentityTransfer", who: "bob", before: offered, asks: reports, answers: one,
			wrong: none, code: connect.CodeInvalidArgument,
		},
		{
			call: "CancelNonHumanIdentityTransfer", who: "alice", before: offered, asks: reports, answers: one,
			wrong: none, code: connect.CodeInvalidArgument,
		},
		{call: "AddNonHumanIdentityTenantMember", who: "alice at acme", before: founded, asks: itsPlace, answers: joined},
		{
			call: "AdminAddNonHumanIdentityTenantMember", who: "oscar", before: founded,
			asks: `{"projectId":"<project>","request":` + itsPlace + `}`, answers: joined,
		},
		{
			call: "ListProjectNonHumanIdentities", who: "olivia", asks: `{"projectId":"<project>","limit":10}`,
			answers: `{"nonHumanIdentities":[` + nonHumanCallsReports() + `],"totalCount":1,"allowedActions":[` +
				`"create","update","deactivate","reactivate","delete","transfer","add_key","revoke_key","revoke_sessions",` +
				`"set_role","set_allowed_networks","suspend_all"]}`,
		},
		{
			call: "GetProjectNonHumanIdentity", who: "olivia", asks: inProject, answers: one,
			wrong: noneInIt, code: connect.CodeInvalidArgument,
		},
		{
			call: "AdminListNonHumanIdentities", who: "oscar", asks: `{"projectId":"<project>","request":{"ownerUserId":"<alice>"}}`,
			answers: `{"nonHumanIdentities":[` + nonHumanCallsReports() + `]}`,
		},
		{
			call: "AdminGetNonHumanIdentity", who: "oscar", asks: inProject, answers: one,
			wrong: noneInIt, code: connect.CodeInvalidArgument,
		},
		{
			call: "SignInNonHumanIdentity", asks: signed, answers: nonHumanCallsGranted("<id>"), wrong: signed, code: connect.CodeUnauthenticated,
			before: func(t *testing.T, w *nonHumanCallsWorld) { t.Helper(); w.signs(t) },
		},
		{
			call: "RenewNonHumanIdentitySession", asks: signed, answers: nonHumanCallsGranted("<session>"),
			wrong: signed, code: connect.CodeUnauthenticated,
			before: func(t *testing.T, w *nonHumanCallsWorld) {
				t.Helper()
				w.signs(t, nonHumanCallsRenewing(w.names["<session>"]))
			},
		},
		{
			call: "RotateNonHumanIdentityKey", asks: signed,
			answers: `{"key":` + nonHumanCallsNextKey("<reports>") + `,"previousKey":` + nonHumanCallsHadKey(`,"lastUsedAt":"<time>"`) + `}`,
			wrong:   signed, code: connect.CodeUnauthenticated,
			before: func(t *testing.T, w *nonHumanCallsWorld) {
				t.Helper()
				w.signs(t, nonHumanCallsRotating("next", w.next))
			},
		},
	}
}

// nonHumanCallsEvery is every call there is about non-human identities, once.
func nonHumanCallsEvery(t *testing.T) []nonHumanCallsRecorded {
	t.Helper()
	every := nonHumanCallsOneWay()
	for _, action := range nonHumanCallsThreeWays() {
		for _, way := range nonHumanCallsWays() {
			every = append(every, way.of(action))
		}
	}
	calls := reflect.TypeFor[nonHumanCalls]()
	served, recorded := make([]string, calls.NumMethod()), make([]string, len(every))
	for i := range served {
		served[i] = calls.Method(i).Name
	}
	for i, one := range every {
		recorded[i] = one.call
	}
	require.ElementsMatch(t, served, recorded)
	return every
}

// nonHumanCallsTaken is what an action leaves: the rows, and what each audit line is about.
type nonHumanCallsTaken struct{ rows, lines []string }

// takes takes an action one way, in a world of its own whose setting does not list that action. Only the console is
// refused, until the setting does.
func (b *nonHumanCallsBench) takes(t *testing.T, way nonHumanCallsWay, action nonHumanCallsRecorded) nonHumanCallsTaken {
	t.Helper()
	w, one := newNonHumanCallsWorld(t, b), way.of(action)
	one.prepare(t, w)
	b.policies.change(w.product, func(p *nonhuman.Policy) {
		p.OwnerActions = slices.DeleteFunc(p.OwnerActions, func(listed string) bool {
			return one.listed == "" || listed == string(one.listed)
		})
	})
	if way.who == "olivia" && one.listed != "" {
		before := w.rows(t)
		w.posts(t, one.who, one.call, one.asks).refuses(t, connect.CodeFailedPrecondition, "owner_action_disabled:")
		assert.Equal(t, before, w.rows(t), "a refusal changes nothing")
		b.policies.change(w.product, func(p *nonhuman.Policy) { p.OwnerActions = nonHumanCallsActions() })
	}
	answer := w.posts(t, one.who, one.call, one.asks)
	require.Empty(t, answer.code, "%s: %s", one.call, answer.said)

	taken := nonHumanCallsTaken{rows: w.rows(t)}
	for _, line := range b.lines(w.product, t, "") {
		assert.Equal(t, w.names["<"+way.who+">"], line.Actor, "%s by %s", line.EventType, way.who)
		taken.lines = append(taken.lines, fmt.Sprintf("%s of %s, done: %t", line.EventType, w.read(line.Target), line.Success))
	}
	slices.Sort(taken.lines)
	return taken
}

// TestThreeSurfacesOneAction takes each action that has three calls on three equal identities, once each way. What is
// left is the same but for who did it.
func TestThreeSurfacesOneAction(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	for _, action := range nonHumanCallsThreeWays() {
		t.Run(action.call, func(t *testing.T) {
			t.Parallel()
			taken := map[string]nonHumanCallsTaken{}
			for _, way := range nonHumanCallsWays() {
				taken[way.who] = b.takes(t, way, action)
			}
			owner, console, operator := taken["alice"], taken["olivia"], taken["oscar"]
			assert.Equal(t, owner.rows, console.rows, "the owner and the console")
			assert.Equal(t, owner.rows, operator.rows, "the owner and an operator")
			assert.NotEmpty(t, console.lines)
			assert.Equal(t, console.lines, operator.lines, "the console and an operator")
			if action.listed == "" {
				assert.Empty(t, owner.lines, "nobody is told that owners look at their own")
				return
			}
			assert.Equal(t, console.lines, owner.lines, "the console and the owner")
		})
	}
}

// nonHumanCallsTurn is a request that is refused, and how an app was told so before.
type nonHumanCallsTurn struct {
	name, who, asks string
	code            connect.Code
	// says are the leading words, for a refusal an app knows by them.
	says string
}

// turns are the requests an app may send of a call that are refused whatever was asked.
func (one nonHumanCallsRecorded) turns() []nonHumanCallsTurn {
	if one.who == "" {
		return []nonHumanCallsTurn{{
			name: "no assertion at all", asks: `{"assertion":"not.an.assertion"}`,
			code: connect.CodeUnauthenticated, says: "non-human identity assertion refused",
		}}
	}
	turns := []nonHumanCallsTurn{{name: "without signing in", asks: one.asks, code: connect.CodeUnauthenticated}}
	elsewhere := strings.ReplaceAll(one.asks, "<project>", "another project")
	unknown := connect.CodePermissionDenied
	switch one.who {
	case "olivia":
		unknown = connect.CodeNotFound
		turns = append(turns, nonHumanCallsTurn{name: "a project that is not there", who: one.who, asks: elsewhere, code: connect.CodePermissionDenied})
		if one.listed != "" {
			turns = append(turns, nonHumanCallsTurn{name: "nothing proved of late", who: "olivia, idle", asks: one.asks, code: connect.CodeFailedPrecondition})
		}
	case "oscar":
		unknown = connect.CodeNotFound
		turns = append(turns,
			nonHumanCallsTurn{name: "a project that is not there", who: one.who, asks: elsewhere, code: connect.CodeNotFound},
			nonHumanCallsTurn{
				name: "no project", who: one.who, asks: strings.Replace(one.asks, `"projectId":"<project>",`, "", 1), code: connect.CodeInvalidArgument,
			})
	}
	if strings.Contains(one.asks, "<reports>") {
		turns = append(turns, nonHumanCallsTurn{
			name: "an identity that is not there", who: one.who, asks: strings.ReplaceAll(one.asks, "<reports>", "nobody"), code: unknown,
		})
	}
	if one.listed == nonhuman.ActionAddKey && one.who != "oscar" {
		turns = append(turns, nonHumanCallsTurn{
			name: "signed in with one step", who: one.who + " with one step", asks: one.asks,
			code: connect.CodeFailedPrecondition, says: "second_factor_required:",
		})
	}
	return turns
}

// nonHumanCallsNews are the fields that answers have and did not have before. An app that does not know them leaves them
// unread.
func nonHumanCallsNews() []string {
	return []string{
		"firstAddedBy", "firstAddedAt", "ownerTenantId", "accountKind", "through", "askedThrough", "duties", "endsAt", "pausedReason",
	}
}

// nonHumanCallsWithout takes the fields that are new out of an answer.
func nonHumanCallsWithout(news []string, answer any) {
	switch answer := answer.(type) {
	case map[string]any:
		for _, field := range news {
			delete(answer, field)
		}
		for _, inside := range answer {
			nonHumanCallsWithout(news, inside)
		}
	case []any:
		for _, inside := range answer {
			nonHumanCallsWithout(news, inside)
		}
	}
}

// TestAnAppFromBefore sends every call as an app does that was built before, and expects what that app was answered
// then. A console session that proved nothing of late has a new word, and its code is the same.
func TestAnAppFromBefore(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	for _, one := range nonHumanCallsEvery(t) {
		t.Run(one.call, func(t *testing.T) {
			t.Parallel()
			w := newNonHumanCallsWorld(t, b)
			one.prepare(t, w)

			before := w.rows(t)
			for _, turn := range one.turns() {
				t.Run(turn.name, func(t *testing.T) {
					w.posts(t, turn.who, one.call, turn.asks).refuses(t, turn.code, turn.says)
				})
			}
			if one.who == "olivia" && one.listed != "" {
				b.policies.change(w.product, nonHumanCallsNoAction)
				w.posts(t, one.who, one.call, one.asks).refuses(t, connect.CodeFailedPrecondition, "owner_action_disabled:")
				b.policies.change(w.product, func(p *nonhuman.Policy) { p.OwnerActions = nonHumanCallsActions() })
			}
			assert.Equal(t, before, w.rows(t), "a refusal changes nothing")

			answer := w.posts(t, one.who, one.call, one.asks)
			require.Empty(t, answer.code, "%s", answer.said)
			var was, is any
			require.NoError(t, json.Unmarshal([]byte(one.answers), &was))
			require.NoError(t, json.Unmarshal([]byte(w.read(answer.said)), &is))
			nonHumanCallsWithout(nonHumanCallsNews(), is)
			assert.Equal(t, was, is)

			if one.wrong != "" {
				w.posts(t, one.who, one.call, one.wrong).refuses(t, one.code, "")
			}
		})
	}
}

// nonHumanCallsForms are the ways a public key can be written. Its first bytes say no more than what kind of key it is
// and are the same in all, so only what comes after them is looked for.
func nonHumanCallsForms(whole []byte) []string {
	const first = 12
	key := whole[first:]
	return []string{
		hex.EncodeToString(key), base64.RawStdEncoding.EncodeToString(key), base64.RawURLEncoding.EncodeToString(key),
		strings.Trim(fmt.Sprint(key), "[]"), //nolint:staticcheck // QF1010: the key as a row of numbers is meant, not as text.
	}
}

// nonHumanCallsSigned are the parts of an assertion that nobody may read: what it says, and what it is signed with.
func nonHumanCallsSigned(t *testing.T, assertion string) []string {
	t.Helper()
	parts := strings.Split(assertion, ".")
	require.Len(t, parts, 3)
	return parts[1:]
}

// TestNothingSecretIsSaid makes every call well and refused, and looks for what was sent with it, and for the tokens
// that were answered, wherever the server writes.
func TestNothingSecretIsSaid(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	for _, one := range nonHumanCallsEvery(t) {
		t.Run(one.call, func(t *testing.T) {
			t.Parallel()
			w := newNonHumanCallsWorld(t, b)
			one.prepare(t, w)
			secrets := slices.Concat(nonHumanCallsForms(w.key.public), nonHumanCallsForms(w.next),
				[]string{nonHumanCallsMark, nonHumanCallsTokenOf("")})

			var refused []nonHumanCallsAnswer
			if one.who == "" {
				mine := w.key.private
				_, w.key.private = nonHumanCallsPair(t)
				one.prepare(t, w)
				secrets = append(secrets, nonHumanCallsSigned(t, w.names["<assertion>"])...)
				refused = append(refused, w.posts(t, one.who, one.call, one.asks))
				w.key.private = mine
				one.prepare(t, w)
				secrets = append(secrets, nonHumanCallsSigned(t, w.names["<assertion>"])...)
			} else {
				refused = append(refused, w.posts(t, "nobody", one.call, one.asks))
			}
			answer := w.posts(t, one.who, one.call, one.asks)
			require.Empty(t, answer.code, "%s", answer.said)
			if one.wrong != "" {
				refused = append(refused, w.posts(t, one.who, one.call, one.wrong))
			}

			said := b.said(w.product, t) + b.said(w.console, t) + b.said(w.staff, t)
			require.Contains(t, said, one.call, "the server writes down who it refuses what")
			for _, answer := range refused {
				require.NotEmpty(t, answer.code, "it is not refused: %s", answer.said)
				said += answer.said + answer.details
			}
			for _, secret := range secrets {
				assert.False(t, strings.Contains(said, secret), "%q is written somewhere", secret)
			}
		})
	}
}
