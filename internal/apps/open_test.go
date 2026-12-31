package apps

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
)

// The moment every test of an opening is at, and how long before and after it things are.
const (
	openingNow    int64 = 1_800_000_000_000
	openingMinute int64 = 60 * 1000
	openingHour         = 60 * openingMinute
	openingDay          = 24 * openingHour
)

// The two addresses of Alice: the one they belong to Acme by, and their own, which is the main one.
const (
	openingWork = "alice@acme.example"
	openingHome = "alice@example.com"
)

// openingDashboards is an app of Acme, and openingBoard one of the project.
var (
	openingDashboards = identity.App{ClientID: "dashboards", TenantID: "acme", SessionSeconds: 3600}
	openingBoard      = identity.App{ClientID: "board", SessionSeconds: 3600}
	openingHuman      = identity.Claims{Kind: identity.ClaimPerson, Role: identity.RoleMember}
)

// openingWith changes one thing about a visitor.
type openingWith func(v *identity.Visitor)

// openingAtAcme is Alice at Acme's door. They are a member by the address "work", which is on Acme's domain, and have an
// address of their own, "home", and a password. This session has proved nothing. Each change adds to that.
func openingAtAcme(changes ...openingWith) identity.Visitor {
	yesterday := openingNow - openingDay
	v := identity.Visitor{
		UserID: "alice",
		Kind:   identity.ClaimPerson,
		Membership: identity.TenantMembership{
			ID: "place", TenantID: "acme", UserID: "alice", IdentifierID: "work",
			Role: identity.RoleMember, Status: identity.PlaceActive,
		},
		Rule: identity.TenantRule{TenantID: "acme", GuestsElsewhere: identity.GuestsElsewhereAnywhere},
		Project: identity.ProjectWays{
			Allowed: []string{
				identity.WayEmailCode, identity.WayPhoneCode, identity.WayPassword, identity.WayPasskey,
				identity.WayProvider, identity.WayCompany, identity.WayAuthenticator, identity.WayRecoveryCode,
			},
			OwnAddresses:       "any",
			AddressInTokens:    true,
			AttachedUnusedDays: 90,
			Times:              identity.Times{RecentSeconds: 900, PhoneQuietDays: 90, RecoveryHoldDays: 7},
		},
		Identifiers: []identity.Identifier{
			{
				ID: "work", UserID: "alice", Kind: identity.KindEmail, Value: openingWork, Address: openingWork,
				Domain: "acme.example", Use: identity.ForSignIn, State: identity.IdentifierActive,
				ProvedAtMs: yesterday, LastUsedAtMs: yesterday,
			},
			{
				ID: "home", UserID: "alice", Kind: identity.KindEmail, Value: openingHome, Address: openingHome,
				Domain: "example.com", Use: identity.ForSignIn, State: identity.IdentifierActive, IsMain: true,
				ProvedAtMs: yesterday, LastUsedAtMs: yesterday,
			},
		},
		ControlledBy:    map[string]string{"work": "acme"},
		ControlledSince: map[string]int64{"work": openingNow - 30*openingDay},
		ControllerRules: map[string]identity.TenantRule{
			"acme": {TenantID: "acme", GuestsElsewhere: identity.GuestsElsewhereAnywhere},
		},
		Connections: map[string]string{"work": "acme-sign-in"},
		PublicMail:  map[string]bool{},
		Credentials: []identity.Credential{{Kind: door.HeldPassword}},
		NowMs:       openingNow,
	}
	for _, change := range changes {
		change(&v)
	}
	return v
}

// openingAtHome is Alice at their own space, with the same account.
func openingAtHome(changes ...openingWith) identity.Visitor {
	v := openingAtAcme()
	v.Membership, v.Rule = identity.TenantMembership{}, identity.TenantRule{}
	for _, change := range changes {
		change(&v)
	}
	return v
}

// openingRule gives the company one rule for its members and its guests.
func openingRule(raw string) openingWith {
	return func(v *identity.Visitor) {
		v.Rule.Members, v.Rule.Guests = json.RawMessage(raw), json.RawMessage(raw)
	}
}

func openingRole(role string) openingWith {
	return func(v *identity.Visitor) { v.Membership.Role = role }
}

// openingHas gives the account a credential. Only a passkey has an id.
func openingHas(kind, id string) openingWith {
	return func(v *identity.Visitor) {
		v.Credentials = append(v.Credentials, identity.Credential{Kind: kind, ID: id})
	}
}

// openingShows has the session prove a way some milliseconds ago: a passkey by its id, and an address by the
// identifier's. A passkey is given to the account too, and was unlocked.
func openingShows(way, madeWith string, agoMs int64) openingWith {
	return func(v *identity.Visitor) {
		proof := identity.SessionProof{SID: "session", Way: way, ProvedAtMs: openingNow - agoMs}
		if way == identity.WayPasskey {
			proof.CredentialID, proof.TwoSteps = madeWith, true
			openingHas(door.HeldPasskey, madeWith)(v)
		} else {
			proof.IdentifierID = madeWith
		}
		v.Proofs = append(v.Proofs, proof)
	}
}

// openingTouched has the session show a passkey a minute ago that was not unlocked.
func openingTouched(v *identity.Visitor) {
	openingShows(identity.WayPasskey, "key", openingMinute)(v)
	v.Proofs[len(v.Proofs)-1].TwoSteps = false
}

// openingBySignIn has the session prove the work address by Acme's own sign-in, in one step or in two.
func openingBySignIn(twoSteps bool) openingWith {
	return func(v *identity.Visitor) {
		v.Proofs = append(v.Proofs, identity.SessionProof{
			SID: "session", Way: identity.WayCompany, Source: "acme-sign-in", IdentifierID: "work", TwoSteps: twoSteps,
			ProvedAtMs: openingNow - openingMinute,
		})
	}
}

// openingByPassword is a session that typed the password a minute ago.
func openingByPassword() openingWith { return openingShows(identity.WayPassword, "", openingMinute) }

// openingHeldByAcme leaves the account no way but the work address and an authenticator that counts as Acme's.
func openingHeldByAcme(v *identity.Visitor) {
	v.Identifiers = v.Identifiers[:1]
	v.Credentials = []identity.Credential{{Kind: door.HeldAuthenticator}}
	openingMarked(door.HeldAuthenticator)(v)
}

// openingMarked makes a credential count as Acme's.
func openingMarked(kind string) openingWith {
	return func(v *identity.Visitor) {
		v.UnderTenant = append(v.UnderTenant, identity.CredentialUnderTenant{UserID: "alice", Kind: kind, TenantID: "acme"})
	}
}

func openingLine(position int32, kind, who, role string) identity.AppAccess {
	return identity.AppAccess{Position: position, WhoKind: kind, Who: who, AppRole: role}
}

// openingSay writes each step that is missing in words: its options with " or " between them, "+" at one to be added,
// and "nothing would do" for a step without any.
func openingSay(missing identity.Missing) []string {
	said := []string{}
	for _, step := range missing {
		options := []string{}
		for _, option := range step {
			words := []string{option.Way}
			if option.IdentifierID != "" {
				words = append(words, option.IdentifierID)
			}
			if option.Add {
				words = append(words, "+")
			}
			options = append(options, strings.Join(words, " "))
		}
		if len(options) == 0 {
			options = append(options, "nothing would do")
		}
		said = append(said, strings.Join(options, " or "))
	}
	return said
}

// TestOpen is who may open an app: whose app it is, how they came in, what their owner's door says, and which line fits
// them.
func TestOpen(t *testing.T) {
	t.Parallel()

	const toAdd = "passkey + or authenticator +"
	hour := openingNow + openingHour
	all := []identity.AppAccess{openingLine(0, WhoEveryone, "", "Viewer")}
	editors := []identity.AppAccess{openingLine(0, WhoGroup, "on-call", "Editor")}
	beta := openingAtAcme(openingByPassword(), func(v *identity.Visitor) {
		v.Membership.TenantID, v.Rule.TenantID = "beta", "beta"
	})
	twoSteps := func(a identity.App) identity.App { a.TwoSteps = true; return a }
	fresh := func(a identity.App) identity.App { a.FreshSeconds = 300; return a }

	for _, c := range []struct {
		name    string
		app     identity.App
		lines   []identity.AppAccess
		v       identity.Visitor
		groups  []string
		sinceMs int64
		// want is the answer without what is missing, which missing says in words.
		want    identity.Opening
		missing []string
	}{
		{
			name: "the project's app, by a proof of their own",
			app:  openingBoard, lines: all, v: openingAtHome(openingByPassword()), groups: []string{"writers"},
			want: identity.Opening{
				MayOpen: true, Fits: true, AppRole: "Viewer", Address: openingHome, ExpiresAtMs: hour,
			},
		},
		{
			name: "the project's app, by nothing but a company's sign-in",
			app:  openingBoard, lines: all, v: openingAtHome(openingBySignIn(true)),
			want: identity.Opening{
				Door: door.MoreProofNeeded, Fits: true, AppRole: "Viewer", Address: openingHome, ExpiresAtMs: hour,
			},
			missing: []string{"password or email_code home"},
		},
		{
			name: "a company's app, by the company's rule",
			app:  openingDashboards, lines: all, v: openingAtAcme(openingRule(`{"ways":["company"]}`), openingBySignIn(false)),
			want: identity.Opening{MayOpen: true, Fits: true, AppRole: "Viewer", Address: openingWork, ExpiresAtMs: hour},
		},
		{
			name: "a company's app, by a way its rule does not take",
			app:  openingDashboards, lines: all, v: openingAtAcme(openingRule(`{"ways":["company"]}`), openingByPassword()),
			want: identity.Opening{
				Door: door.MoreProofNeeded, Fits: true, AppRole: "Viewer", Address: openingWork, ExpiresAtMs: hour,
			},
			missing: []string{"company work"},
		},
		{
			name: "the visitor stands at another company than the app's",
			app:  openingDashboards, lines: all, v: beta, want: identity.Opening{Door: door.NotAMember},
		},
		{
			name: "the visitor stands at a company, and the app is the project's",
			app:  openingBoard, lines: all, v: openingAtAcme(openingByPassword()), want: identity.Opening{Door: door.NotAMember},
		},
		{
			name: "the visitor stands at their own space, and the app is a company's",
			app:  openingDashboards, lines: all, v: openingAtHome(openingByPassword()),
			want: identity.Opening{Door: door.NotAMember},
		},
		{
			name: "no line",
			app:  openingBoard, v: openingAtHome(openingByPassword()),
			want: identity.Opening{Address: openingHome, ExpiresAtMs: hour},
		},
		{
			name: "the second line decides where the first does not fit",
			app:  openingDashboards, lines: []identity.AppAccess{editors[0], openingLine(1, WhoEveryone, "", "Viewer")},
			v:    openingAtAcme(openingByPassword()),
			want: identity.Opening{MayOpen: true, Fits: true, AppRole: "Viewer", Address: openingWork, ExpiresAtMs: hour},
		},
		{
			name: "the first of two that fit",
			app:  openingDashboards, lines: []identity.AppAccess{editors[0], openingLine(1, WhoEveryone, "", "Viewer")},
			v: openingAtAcme(openingByPassword()), groups: []string{"on-call"},
			want: identity.Opening{
				MayOpen: true, Fits: true, AppRole: "Editor", Address: openingWork, ExpiresAtMs: hour,
			},
		},
		{
			name: "a missing step still says that no line fits",
			app:  openingDashboards, lines: editors, v: openingAtAcme(),
			want:    identity.Opening{Door: door.MoreProofNeeded, Address: openingWork, ExpiresAtMs: hour},
			missing: []string{"email_code work or email_code home or password or company work or passkey +"},
		},
		{
			name: "only the app asks for two steps, so the door is open",
			app:  twoSteps(openingBoard), lines: all, v: openingAtHome(openingByPassword()),
			want:    identity.Opening{Fits: true, AppRole: "Viewer", Address: openingHome, ExpiresAtMs: hour},
			missing: []string{toAdd},
		},
		{
			name: "only the app asks for a newer proof",
			app:  fresh(openingDashboards), lines: all, v: openingAtAcme(openingShows(identity.WayPassword, "", openingHour)),
			want:    identity.Opening{Fits: true, AppRole: "Viewer", Address: openingWork, ExpiresAtMs: hour},
			missing: []string{"email_code work or email_code home or password or company work or passkey +"},
		},
		{
			name: "the request asks for a newer proof",
			app:  openingBoard, lines: all, v: openingAtHome(openingByPassword()), sinceMs: openingNow,
			want:    identity.Opening{Fits: true, AppRole: "Viewer", Address: openingHome, ExpiresAtMs: hour},
			missing: []string{"password or email_code home"},
		},
		{
			name: "a place that ends sooner than the app's time",
			app:  openingDashboards, lines: all,
			v: openingAtAcme(openingByPassword(), func(v *identity.Visitor) {
				v.Membership.EndsAtMs = openingNow + openingMinute
			}),
			want: identity.Opening{
				MayOpen: true, Fits: true, AppRole: "Viewer", Address: openingWork, ExpiresAtMs: openingNow + openingMinute,
			},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got := Open(c.app, c.lines, openingHuman, c.v, c.groups, c.sinceMs)
			assert.Equal(t, got, Open(c.app, c.lines, openingHuman, c.v, c.groups, c.sinceMs), "the same input twice")
			if c.sinceMs == 0 {
				assert.Equal(t, got.Opening, New(Deps{}).Open(c.app, c.lines, openingHuman, c.v, c.groups))
			}
			assert.ElementsMatch(t, c.missing, openingSay(got.Missing))
			got.Missing = nil
			assert.Equal(t, c.want, got.Opening)
		})
	}

	t.Run("each kind of line, against each kind of person", testOpenLines)
	t.Run("two steps, asked by the app, the door, both or neither", testOpenTwoSteps)
}

// testOpenLines asks one line at a time about one person at a time: alone, before a line for everybody, and after it.
func testOpenLines(t *testing.T) {
	t.Parallel()

	tested := map[string]identity.AppAccess{
		"everyone":        openingLine(1, WhoEveryone, "", "Editor"),
		"a group":         openingLine(1, WhoGroup, "on-call", "Editor"),
		"a member":        openingLine(1, WhoRole, identity.RoleMember, "Editor"),
		"an admin":        openingLine(1, WhoRole, identity.RoleAdmin, "Editor"),
		"a person":        openingLine(1, WhoHuman, "alice", "Editor"),
		"somebody else":   openingLine(1, WhoHuman, "bob", "Editor"),
		"an unknown kind": openingLine(1, "department", "sales", "Editor"),
	}
	before, after := openingLine(0, WhoEveryone, "", "Viewer"), openingLine(2, WhoEveryone, "", "Viewer")

	inAcme := func(changes ...openingWith) identity.Visitor {
		return openingAtAcme(append([]openingWith{openingByPassword()}, changes...)...)
	}
	home := openingAtHome(openingByPassword())
	as := func(role string) identity.Claims { return identity.Claims{Kind: identity.ClaimPerson, Role: role} }
	for _, person := range []struct {
		name   string
		app    identity.App
		token  identity.Claims
		v      identity.Visitor
		groups []string
		door   string
		fits   []string
	}{
		{
			name: "a member of the company", app: openingDashboards, token: as(identity.RoleMember), v: inAcme(),
			fits: []string{"everyone", "a member", "a person"},
		},
		{
			name: "a member of the company who is an owner of the project",
			app:  openingDashboards, token: as(identity.RoleOwner), v: inAcme(),
			fits: []string{"everyone", "a member", "a person"},
		},
		{
			name: "an admin of the company with one duty", app: openingDashboards, token: as(identity.RoleMember),
			v: inAcme(openingRole(identity.RoleAdmin), func(v *identity.Visitor) {
				v.Membership.Duties = []string{identity.DutyPeople}
			}),
			fits: []string{"everyone", "a member", "an admin", "a person"},
		},
		{
			name: "an admin of the company with every duty", app: openingDashboards, token: as(identity.RoleMember),
			v:    inAcme(openingRole(identity.RoleAdmin)),
			fits: []string{"everyone", "a member", "an admin", "a person"},
		},
		{
			name: "an owner of the company", app: openingDashboards, token: as(identity.RoleMember),
			v:    inAcme(openingRole(identity.RoleOwner)),
			fits: []string{"everyone", "a member", "an admin", "a person"},
		},
		{
			name: "a guest of the company", app: openingDashboards, token: as(identity.RoleMember),
			v: inAcme(openingRole(identity.RoleGuest)), fits: []string{"everyone", "a person"},
		},
		{
			name: "somebody in the group", app: openingDashboards, token: as(identity.RoleMember), v: inAcme(),
			groups: []string{"sales", "on-call"}, fits: []string{"everyone", "a group", "a member", "a person"},
		},
		{
			// Groups are told apart by their ids, so another owner's of the same name is another one.
			name: "somebody in another owner's group of the same name",
			app:  openingDashboards, token: as(identity.RoleMember), v: inAcme(),
			groups: []string{"on-call-of-beta"}, fits: []string{"everyone", "a member", "a person"},
		},
		{
			// A company that is suspended is one where nobody has a place: whoever reads the visitor leaves it out.
			name: "a stranger, or anybody where the company is suspended",
			app:  openingDashboards, token: as(identity.RoleOwner), door: door.NotAMember,
			v: inAcme(func(v *identity.Visitor) { v.Membership = identity.TenantMembership{} }),
		},
		{
			name: "a member whose place is paused", app: openingDashboards, token: as(identity.RoleMember),
			door: door.AddressGone,
			v: inAcme(func(v *identity.Visitor) {
				v.Membership.Status, v.Membership.PausedReason = identity.PlacePaused, identity.PausedTakenBack
			}),
		},
		{
			name: "a member the company switched off", app: openingDashboards, token: as(identity.RoleMember),
			door: door.NotAMember,
			v:    inAcme(func(v *identity.Visitor) { v.Membership.Status = identity.PlaceSuspended }),
		},
		{
			name: "a child", app: openingDashboards, token: identity.Claims{Kind: identity.ClaimChild}, v: inAcme(),
		},
		{
			name: "a child, by the visitor alone", app: openingBoard, token: as(identity.RoleOwner),
			v: openingAtHome(openingByPassword(), func(v *identity.Visitor) { v.ManagedChild = true }),
		},
		{
			name: "a non-human identity", app: openingDashboards, token: identity.Claims{Kind: identity.ClaimNonHuman}, v: inAcme(),
		},
		{
			name: "somebody at the project", app: openingBoard, token: as(identity.RoleMember), v: home,
			fits: []string{"everyone", "a member", "a person"},
		},
		{
			name: "somebody at the project with no role", app: openingBoard, token: as(""), v: home,
			fits: []string{"everyone", "a person"},
		},
		{
			name: "an admin of the project", app: openingBoard, token: as(identity.RoleAdmin), v: home,
			fits: []string{"everyone", "a member", "an admin", "a person"},
		},
		{
			name: "an owner of the project", app: openingBoard, token: as(identity.RoleOwner), v: home,
			fits: []string{"everyone", "a member", "an admin", "a person"},
		},
		{
			name: "somebody in a group of the project", app: openingBoard, token: as(identity.RoleMember), v: home,
			groups: []string{"on-call"}, fits: []string{"everyone", "a group", "a member", "a person"},
		},
	} {
		t.Run(person.name, func(t *testing.T) {
			t.Parallel()
			inside := len(person.fits) > 0
			for name, line := range tested {
				for where, c := range map[string]struct {
					lines []identity.AppAccess
					role  string
				}{
					"alone":                    {lines: []identity.AppAccess{line}},
					"before one for everybody": {lines: []identity.AppAccess{after, line}, role: "Viewer"},
					"after one for everybody":  {lines: []identity.AppAccess{line, before}, role: "Viewer"},
				} {
					says := name + ", " + where
					want := c.role
					if slices.Contains(person.fits, name) && where != "after one for everybody" {
						want = "Editor"
					}
					got := Open(person.app, c.lines, person.token, person.v, person.groups, 0)
					assert.Equal(t, person.door, got.Door, says)
					assert.Empty(t, got.Missing, says)
					if !inside {
						assert.Equal(t, identity.Opening{Door: person.door}, got.Opening, says)
						continue
					}
					assert.Equal(t, want != "", got.Fits, says)
					assert.Equal(t, want != "", got.MayOpen, says)
					assert.Equal(t, want, got.AppRole, says)
					assert.Equal(t, want, got.Line.AppRole, says)
				}
			}
			none := Open(person.app, nil, person.token, person.v, person.groups, 0)
			assert.False(t, none.MayOpen, "an app with no line opens for nobody")
			assert.False(t, none.Fits)
		})
	}
}

// testOpenTwoSteps asks for two steps in every place they can be asked in, of sessions that proved more and less.
func testOpenTwoSteps(t *testing.T) {
	t.Parallel()

	code := openingShows(identity.WayAuthenticator, "", openingMinute)
	for _, session := range []struct {
		name string
		by   []openingWith
		two  bool
	}{
		{"a password", []openingWith{openingByPassword()}, false},
		{"a password and a code to an address, which are both first steps", []openingWith{
			openingByPassword(), openingShows(identity.WayEmailCode, "home", openingMinute),
		}, false},
		{"a password and an authenticator", []openingWith{openingByPassword(), code}, true},
		{"a password and an authenticator, of different ages", []openingWith{
			openingShows(identity.WayPassword, "", 20*openingDay), code,
		}, true},
		{"a passkey", []openingWith{openingShows(identity.WayPasskey, "key", openingMinute)}, true},
		{"a passkey that was only touched", []openingWith{openingTouched}, false},
		{"a passkey that was only touched and a password", []openingWith{openingTouched, openingByPassword()}, true},
	} {
		for _, app := range []identity.App{openingDashboards, openingBoard} {
			for _, asked := range []struct {
				name      string
				app, door bool
			}{
				{"neither", false, false}, {"the app", true, false}, {"the door", false, true}, {"both", true, true},
			} {
				if app.TenantID == "" && asked.door {
					continue // Somebody's own space asks nobody for two.
				}
				t.Run(app.ClientID+", asked by "+asked.name+", "+session.name, func(t *testing.T) {
					t.Parallel()
					v := openingAtHome(session.by...)
					if app.TenantID != "" {
						v = openingAtAcme(session.by...)
					}
					// So that there is something to offer in each case.
					openingHas(door.HeldAuthenticator, "")(&v)
					if asked.door {
						openingRule(`{"two_steps":true}`)(&v)
					}
					asking := app
					asking.TwoSteps = asked.app

					got := Open(asking, []identity.AppAccess{openingLine(0, WhoEveryone, "", "Viewer")}, openingHuman, v, nil, 0)
					missing := (asked.app || asked.door) && !session.two
					assert.Equal(t, !missing, got.MayOpen)
					assert.Equal(t, missing, len(got.Missing) > 0)
					assert.True(t, got.Fits)
					if missing && asked.door {
						assert.Equal(t, door.MoreProofNeeded, got.Door)
					} else {
						assert.Empty(t, got.Door)
					}
				})
			}
		}
	}
}

func TestOwnersDoor(t *testing.T) {
	t.Parallel()

	bySignIn := openingBySignIn(true)
	assert.Empty(t, ownersDoor(openingDashboards, openingAtAcme(bySignIn)))
	assert.Equal(t, []string{"password or email_code home"}, openingSay(ownersDoor(openingBoard, openingAtHome(bySignIn))))
}

func TestMayOpenApps(t *testing.T) {
	t.Parallel()

	child := identity.Visitor{ManagedChild: true}
	for _, c := range []struct {
		name  string
		token identity.Claims
		v     identity.Visitor
		want  bool
	}{
		{"a person", identity.Claims{Kind: identity.ClaimPerson}, identity.Visitor{}, true},
		{"a child by the token", identity.Claims{Kind: identity.ClaimChild}, identity.Visitor{}, false},
		{"a child by the visitor", identity.Claims{Kind: identity.ClaimPerson}, child, false},
		{"a non-human identity", identity.Claims{Kind: identity.ClaimNonHuman}, identity.Visitor{}, false},
		{"an anonymous account", identity.Claims{Kind: identity.ClaimAnonymous}, identity.Visitor{}, false},
		{
			"a token given past the rule",
			identity.Claims{Kind: identity.ClaimPerson, BreakGlass: true},
			identity.Visitor{},
			false,
		},
		{"an empty kind", identity.Claims{Role: identity.RoleOwner}, identity.Visitor{}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, mayOpenApps(c.token, c.v))
		})
	}
}

func TestClosed(t *testing.T) {
	t.Parallel()

	place := func(change func(place *identity.TenantMembership)) identity.Visitor {
		return openingAtAcme(func(v *identity.Visitor) { change(&v.Membership) })
	}
	elsewhere := openingAtAcme(openingRule(`{"networks":["192.0.2.0/24"]}`), func(v *identity.Visitor) {
		v.Network = "198.51.100.7"
	})
	for _, c := range []struct {
		name string
		app  identity.App
		v    identity.Visitor
		want string
	}{
		{"a member", openingDashboards, openingAtAcme(), ""},
		{"one with no place", openingDashboards, openingAtHome(), door.NotAMember},
		{
			"a visitor of another company", openingDashboards,
			place(func(p *identity.TenantMembership) { p.TenantID = "beta" }), door.NotAMember,
		},
		{
			"switched off by the company", openingDashboards,
			place(func(p *identity.TenantMembership) { p.Status = identity.PlaceSuspended }), door.NotAMember,
		},
		{
			"the address is gone", openingDashboards,
			place(func(p *identity.TenantMembership) {
				p.Status, p.PausedReason = identity.PlacePaused, identity.PausedTakenBack
			}), door.AddressGone,
		},
		{
			"the place is over", openingDashboards,
			place(func(p *identity.TenantMembership) { p.EndsAtMs = openingNow }), door.Ended,
		},
		{"from another network", openingDashboards, elsewhere, door.OtherNetwork},
		{"a project's app", openingBoard, openingAtHome(), ""},
		{"a project's app, at a company's door", openingBoard, openingAtAcme(), door.NotAMember},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, closed(c.app, c.v))
		})
	}
}

func TestFitting(t *testing.T) {
	t.Parallel()

	everyone := openingLine(5, WhoEveryone, "", "Viewer")
	for _, c := range []struct {
		name   string
		lines  []identity.AppAccess
		userID string
		role   string
		groups []string
		// want is the role of the line that fits, and empty where none does.
		want string
	}{
		{name: "everyone", lines: []identity.AppAccess{everyone}, want: "Viewer"},
		{
			name: "in the group", lines: []identity.AppAccess{openingLine(0, WhoGroup, "g1", "Editor")},
			groups: []string{"g2", "g1"}, want: "Editor",
		},
		{name: "in another group", lines: []identity.AppAccess{openingLine(0, WhoGroup, "g1", "Editor")}, groups: []string{"g2"}},
		{name: "in no group", lines: []identity.AppAccess{openingLine(0, WhoGroup, "g1", "Editor")}},
		{
			name: "the person", lines: []identity.AppAccess{openingLine(0, WhoHuman, "alice", "Editor")},
			userID: "alice", want: "Editor",
		},
		{name: "another person", lines: []identity.AppAccess{openingLine(0, WhoHuman, "alice", "Editor")}, userID: "bob"},
		{
			name: "just the role", lines: []identity.AppAccess{openingLine(0, WhoRole, identity.RoleAdmin, "Editor")},
			role: identity.RoleAdmin, want: "Editor",
		},
		{
			name: "an owner at a line for admins", lines: []identity.AppAccess{openingLine(0, WhoRole, identity.RoleAdmin, "Editor")},
			role: identity.RoleOwner, want: "Editor",
		},
		{
			name: "a guest at a line for members", lines: []identity.AppAccess{openingLine(0, WhoRole, identity.RoleMember, "Editor")},
			role: identity.RoleGuest,
		},
		{
			name: "a guest at a line for guests", lines: []identity.AppAccess{openingLine(0, WhoRole, identity.RoleGuest, "Editor")},
			role: identity.RoleGuest, want: "Editor",
		},
		{name: "no role at a line for a role", lines: []identity.AppAccess{openingLine(0, WhoRole, identity.RoleGuest, "Editor")}},
		{
			name: "a role nobody knows", lines: []identity.AppAccess{openingLine(0, WhoRole, identity.RoleGuest, "Editor")},
			role: "superuser",
		},
		{
			name: "a line for a role nobody knows", lines: []identity.AppAccess{openingLine(0, WhoRole, "superuser", "Editor")},
			role: identity.RoleOwner,
		},
		{name: "a line that names the empty role", lines: []identity.AppAccess{openingLine(0, WhoRole, "", "Editor")}},
		{name: "a line that names nobody", lines: []identity.AppAccess{openingLine(0, WhoHuman, "", "Editor")}},
		{
			name: "a line that names no group", lines: []identity.AppAccess{openingLine(0, WhoGroup, "", "Editor")},
			groups: []string{""},
		},
		{
			name: "an unknown kind", lines: []identity.AppAccess{openingLine(0, "department", "alice", "Editor")},
			userID: "alice", role: identity.RoleOwner, groups: []string{"alice"},
		},
		{name: "no lines", userID: "alice", role: identity.RoleOwner},
		{
			name:   "the order is that of the positions and not of the slice",
			lines:  []identity.AppAccess{everyone, openingLine(1, WhoHuman, "alice", "Admin"), openingLine(3, WhoGroup, "g1", "Editor")},
			userID: "alice", groups: []string{"g1"}, want: "Admin",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			given := slices.Clone(c.lines)
			line, fits := fitting(c.lines, c.userID, c.role, c.groups)
			assert.Equal(t, c.want != "", fits)
			assert.Equal(t, c.want, line.AppRole)
			assert.Equal(t, given, c.lines, "the lines are the caller's")
		})
	}
}

func TestKnownBy(t *testing.T) {
	t.Parallel()

	identifier := func(id string, change func(i *identity.Identifier)) openingWith {
		return func(v *identity.Visitor) {
			change(&v.Identifiers[slices.IndexFunc(v.Identifiers, func(i identity.Identifier) bool { return i.ID == id })])
		}
	}
	belongsBy := func(i identity.Identifier) openingWith {
		i.State, i.ProvedAtMs = identity.IdentifierActive, openingNow-openingDay
		return func(v *identity.Visitor) {
			v.Identifiers = append(v.Identifiers, i)
			v.Membership.IdentifierID = i.ID
		}
	}
	unproved := func(i *identity.Identifier) { i.ProvedAtMs, i.State = 0, identity.IdentifierUnproved }
	digest := func(i *identity.Identifier) { i.Value, i.Address, i.ValueKeyVersion = "3q2+7w", "", 1 }
	given := func(tenantID string) func(i *identity.Identifier) {
		return func(i *identity.Identifier) { i.ProvedAtMs, i.OfferedByTenantID = 0, tenantID }
	}
	for _, c := range []struct {
		name string
		app  identity.App
		v    identity.Visitor
		want string
	}{
		{"a company's app gets the work address and not the main one", openingDashboards, openingAtAcme(), openingWork},
		{"a project's app gets the main one", openingBoard, openingAtHome(), openingHome},
		{
			"by an address on an alias of the company's domain", openingDashboards,
			openingAtAcme(identifier("work", func(i *identity.Identifier) { i.Address = "alice@acme-corp.example" })), openingWork,
		},
		{
			"a person with a phone only, at a company", openingDashboards,
			openingAtAcme(belongsBy(identity.Identifier{ID: "phone", Kind: identity.KindPhone, Value: "+15550100"})), "",
		},
		{
			"a person with a phone only, at the project", openingBoard,
			openingAtHome(func(v *identity.Visitor) {
				v.Identifiers = []identity.Identifier{{
					ID: "phone", Kind: identity.KindPhone, Value: "+15550100", IsMain: true,
					State: identity.IdentifierActive, ProvedAtMs: openingNow,
				}}
			}), "",
		},
		{
			"belongs by the address a company's sign-in names", openingDashboards,
			openingAtAcme(belongsBy(identity.Identifier{
				ID: "page", Kind: identity.KindCompany, Value: "subject-1", Address: openingWork,
			})), openingWork,
		},
		{
			"belongs by a provider's account that names an address nobody proved", openingDashboards,
			openingAtAcme(belongsBy(identity.Identifier{
				ID: "account", Kind: identity.KindProvider, Value: "subject-2", Address: "alice@ceo.example",
			})), "",
		},
		{
			"belongs by a provider's account that names an address of theirs", openingDashboards,
			openingAtAcme(belongsBy(identity.Identifier{
				ID: "account", Kind: identity.KindProvider, Value: "subject-2", Address: openingHome,
			})), openingHome,
		},
		{
			"belongs by a username", openingDashboards,
			openingAtAcme(belongsBy(identity.Identifier{ID: "name", Kind: identity.KindUsername, Value: "alice"})), "",
		},
		{"an address of the company that is not proved", openingDashboards, openingAtAcme(identifier("work", unproved)), ""},
		{
			"an address the company gave and nobody proved", openingDashboards,
			openingAtAcme(identifier("work", given("acme"))), openingWork,
		},
		{
			"an address that a company gave whose domain it is no more", openingDashboards,
			openingAtAcme(identifier("work", given("beta"))), "",
		},
		{
			"a main address the company gave, at the project", openingBoard,
			openingAtHome(identifier("home", func(i *identity.Identifier) { i.IsMain = false }),
				identifier("work", func(i *identity.Identifier) {
					given("acme")(i)
					i.IsMain = true
				})), openingWork,
		},
		{"a main address that is not proved", openingBoard, openingAtHome(identifier("home", unproved)), ""},
		{
			"no main address", openingBoard,
			openingAtHome(identifier("home", func(i *identity.Identifier) { i.IsMain = false })), "",
		},
		{"a company's address of which only a digest is kept", openingDashboards, openingAtAcme(identifier("work", digest)), ""},
		{"a main address of which only a digest is kept", openingBoard, openingAtHome(identifier("home", digest)), ""},
		{
			"addresses kept out of tokens, at a company", openingDashboards,
			openingAtAcme(func(v *identity.Visitor) { v.Project.AddressInTokens = false }), "",
		},
		{
			"addresses kept out of tokens, at the project", openingBoard,
			openingAtHome(func(v *identity.Visitor) { v.Project.AddressInTokens = false }), "",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, knownBy(c.app, c.v))
		})
	}
}

func TestEndsAt(t *testing.T) {
	t.Parallel()

	again := openingRule(`{"again_after_seconds":300}`)
	endsIn := func(ms int64) openingWith {
		return func(v *identity.Visitor) { v.Membership.EndsAtMs = openingNow + ms }
	}
	// The password is a minute old and the authenticator's code four.
	twice := openingAtAcme(again, openingHas(door.HeldAuthenticator, ""), openingByPassword(),
		openingShows(identity.WayAuthenticator, "", 4*openingMinute))
	twoSteps := openingDashboards
	twoSteps.TwoSteps = true
	long := openingBoard
	long.SessionSeconds = maxSessionSeconds

	for _, c := range []struct {
		name string
		app  identity.App
		v    identity.Visitor
		// want is in milliseconds from now.
		want int64
	}{
		{"the app's hour, where the rule does not ask again", openingDashboards, openingAtAcme(openingByPassword()), openingHour},
		{"a place that ends in ten minutes", openingDashboards, openingAtAcme(openingByPassword(), endsIn(10*openingMinute)), 10 * openingMinute},
		{"a place that ends later than the app's hour", openingDashboards, openingAtAcme(openingByPassword(), endsIn(openingDay)), openingHour},
		{"a rule that asks again five minutes after the proof", openingDashboards, openingAtAcme(again, openingByPassword()), 4 * openingMinute},
		{
			"a rule that asks again, and a place that ends before", openingDashboards,
			openingAtAcme(again, openingByPassword(), endsIn(openingMinute)), openingMinute,
		},
		{"a second step grows old, where nobody asks for two", openingDashboards, twice, 4 * openingMinute},
		{"the older of two that are both needed", twoSteps, twice, openingMinute},
		{"where the door is shut, the place's end", openingDashboards, openingAtAcme(again, endsIn(openingMinute)), openingMinute},
		{"a project's app", openingBoard, openingAtHome(openingByPassword()), openingHour},
		{"a project's app with the longest time", long, openingAtHome(openingByPassword()), 12 * openingHour},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, openingNow+c.want, endsAt(c.app, c.v))
		})
	}
}

func TestAsks(t *testing.T) {
	t.Parallel()

	twoSteps := func(a identity.App) identity.App { a.TwoSteps = true; return a }
	fresh := func(a identity.App) identity.App { a.FreshSeconds = 300; return a }
	old := openingShows(identity.WayPassword, "", openingHour)
	const (
		toAdd      = "passkey + or authenticator +"
		anyAtAcme  = "email_code work or email_code home or password or company work or passkey +"
		anyOfTheir = "password or email_code home"
	)
	earlier := openingShows(identity.WayEarlier, "", openingMinute)
	for _, c := range []struct {
		name    string
		app     identity.App
		v       identity.Visitor
		sinceMs int64
		want    []string
	}{
		{"nothing asked", openingBoard, openingAtHome(openingByPassword()), 0, []string{}},
		{"nothing asked, at a company", openingDashboards, openingAtAcme(openingByPassword()), 0, []string{}},
		{"two steps with one proof", twoSteps(openingBoard), openingAtHome(openingByPassword()), 0, []string{toAdd}},
		{
			"two steps with one proof, at a company, whose own sign-in may be two",
			twoSteps(openingDashboards), openingAtAcme(openingByPassword()), 0,
			[]string{"company work or " + toAdd},
		},
		{
			"two steps with a passkey",
			twoSteps(openingBoard), openingAtHome(openingShows(identity.WayPasskey, "key", openingMinute)), 0,
			[]string{},
		},
		{
			"two steps with nothing proved asks for the first alone",
			twoSteps(openingBoard), openingAtHome(), 0,
			[]string{anyOfTheir},
		},
		{"a proof older than the app takes", fresh(openingBoard), openingAtHome(old), 0, []string{anyOfTheir}},
		{"a proof older than the app takes, at a company", fresh(openingDashboards), openingAtAcme(old), 0, []string{anyAtAcme}},
		{"a proof the app takes and the request does not", fresh(openingBoard), openingAtHome(openingByPassword()), openingNow, []string{anyOfTheir}},
		{"a proof the request takes and the app does not", fresh(openingBoard), openingAtHome(old), openingNow - openingDay, []string{anyOfTheir}},
		{"a proof older than the request takes", openingBoard, openingAtHome(openingByPassword()), openingNow, []string{anyOfTheir}},
		{"a session from before proofs were kept", openingDashboards, openingAtAcme(earlier), 0, []string{}},
		{"its age is not known, so it is never a new one", fresh(openingDashboards), openingAtAcme(earlier), 0, []string{anyAtAcme}},
		{
			"a door that asks for more than the app", openingDashboards,
			openingAtAcme(openingRule(`{"two_steps":true,"ways":["password","authenticator"]}`), openingByPassword()), 0,
			[]string{"authenticator +"},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, openingSay(asks(c.app, c.v, c.sinceMs)))
		})
	}

	t.Run("it is never less than the door asks", testAsksNoLess)
}

// testAsksNoLess holds what an app asks against what its owner's door asks alone, for every rule and set of proofs.
// Whatever meets the app has to meet the door: to each step of the door there is one of the app that no other way meets.
func testAsksNoLess(t *testing.T) {
	t.Parallel()

	rules := []string{
		``, `{"two_steps":true}`, `{"ways":["password"]}`, `{"ways":["company"]}`, `{"ways":["passkey"],"two_steps":true}`,
		`{"address":"the_one_they_belong_by"}`, `{"again_after_seconds":300}`, `{"own_way_too":true,"ways":["company"]}`,
		`{"verified_phone":true}`, `{"networks":["192.0.2.0/24"]}`, `{"unknown":true}`,
	}
	proofs := map[string][]openingWith{
		"nothing":                         nil,
		"a password":                      {openingByPassword()},
		"an old password":                 {openingShows(identity.WayPassword, "", openingHour)},
		"a password and an authenticator": {openingByPassword(), openingShows(identity.WayAuthenticator, "", openingMinute)},
		"an authenticator alone":          {openingShows(identity.WayAuthenticator, "", openingMinute)},
		"a passkey":                       {openingShows(identity.WayPasskey, "key", openingMinute)},
		"a passkey that was only touched": {openingTouched},
		"a code to work":                  {openingShows(identity.WayEmailCode, "work", openingMinute)},
		"a code to home":                  {openingShows(identity.WayEmailCode, "home", openingMinute)},
		"the company's sign-in":           {openingBySignIn(true)},
		"from before proofs were kept":    {openingShows(identity.WayEarlier, "", openingMinute)},
	}
	within := func(step, of []identity.Need) bool {
		return !slices.ContainsFunc(step, func(need identity.Need) bool {
			return !slices.ContainsFunc(of, func(other identity.Need) bool {
				return assert.ObjectsAreEqual(need, other)
			})
		})
	}
	opens := 0
	for name, by := range proofs {
		visitors := map[string]identity.Visitor{"their own space": openingAtHome(by...)}
		for _, rule := range rules {
			visitors[rule] = openingAtAcme(append([]openingWith{openingRule(rule)}, by...)...)
		}
		for at, v := range visitors {
			openingHas(door.HeldAuthenticator, "")(&v)
			for _, app := range []identity.App{{}, {TwoSteps: true}, {FreshSeconds: 60}, {TwoSteps: true, FreshSeconds: 300}} {
				app.TenantID = v.Membership.TenantID
				says := name + ", at " + at
				missing := asks(app, v, 0)
				if len(missing) == 0 {
					opens++
				}
				for _, step := range ownersDoor(app, v) {
					met := slices.ContainsFunc(missing, func(asked []identity.Need) bool { return within(asked, step) })
					assert.True(t, met, "%s: the door misses %v, and the app only %v", says, step, missing)
				}
			}
		}
	}
	require.NotZero(t, opens, "some of them open")
}

func TestStricter(t *testing.T) {
	t.Parallel()

	const since = openingNow - 5*openingMinute
	edge := openingShows(identity.WayPassword, "", 5*openingMinute)
	past := openingShows(identity.WayEmailCode, "home", 5*openingMinute+1)
	twoSteps := openingDashboards
	twoSteps.TwoSteps = true

	t.Run("old proofs go, and one at the edge stays", func(t *testing.T) {
		t.Parallel()
		given := openingAtAcme(past, edge, openingShows(identity.WayEarlier, "", 0))
		got := stricter(openingDashboards, given, since)
		require.Len(t, got.Proofs, 1)
		assert.Equal(t, identity.WayPassword, got.Proofs[0].Way)
		assert.Len(t, given.Proofs, 3, "the caller's visitor is unchanged")
	})
	t.Run("every proof stays where no age is asked", func(t *testing.T) {
		t.Parallel()
		given := openingAtAcme(past, edge, openingShows(identity.WayEarlier, "", 0))
		assert.Equal(t, given, stricter(openingDashboards, given, 0))
	})
	t.Run("a visit past the rule goes", func(t *testing.T) {
		t.Parallel()
		given := openingAtAcme(func(v *identity.Visitor) {
			v.Visit = identity.TenantVisit{EnteredAtMs: openingNow - openingHour, GlassBrokenAtMs: openingNow - openingMinute}
		})
		got := stricter(openingDashboards, given, 0)
		assert.Zero(t, got.Visit.GlassBrokenAtMs)
		assert.Equal(t, openingNow-openingHour, got.Visit.EnteredAtMs)
		assert.NotZero(t, given.Visit.GlassBrokenAtMs, "the caller's visitor is unchanged")
	})
	t.Run("two steps in each part that is set", func(t *testing.T) {
		t.Parallel()
		given := openingAtAcme(func(v *identity.Visitor) {
			v.Rule.Members = json.RawMessage(`{"ways":["password","passkey"]}`)
			v.Rule.Guests = nil
			v.Rule.Children = json.RawMessage(`{}`)
			v.Rule.Ours = json.RawMessage(`{"ways":["company"]}`)
			v.Rule.Groups = json.RawMessage(`[{"group_id":"nurses","rule":{"ways":["passkey"]}},{"group_id":"doctors","rule":{}}]`)
		})
		got := stricter(twoSteps, given, 0)
		assert.JSONEq(t, `{"ways":["password","passkey"],"address":"any","two_steps":true}`, string(got.Rule.Members))
		assert.JSONEq(t, `{"address":"any","two_steps":true}`, string(got.Rule.Guests))
		assert.JSONEq(t, `{"address":"any","two_steps":true}`, string(got.Rule.Children))
		assert.JSONEq(t, `{"ways":["company"],"address":"any","two_steps":true}`, string(got.Rule.Ours))
		assert.JSONEq(t, `[
			{"group_id":"nurses","rule":{"ways":["passkey"],"address":"any","two_steps":true}},
			{"group_id":"doctors","rule":{"address":"any","two_steps":true}}
		]`, string(got.Rule.Groups))
		assert.JSONEq(t, `{"ways":["password","passkey"]}`, string(given.Rule.Members), "the caller's visitor is unchanged")
	})
	t.Run("a part that is not set stays so", func(t *testing.T) {
		t.Parallel()
		for _, unset := range []json.RawMessage{nil, {}, json.RawMessage(`null`), json.RawMessage(" null\n")} {
			got := stricter(twoSteps, openingAtAcme(func(v *identity.Visitor) {
				v.Rule.Children, v.Rule.Ours = unset, unset
			}), 0)
			assert.Equal(t, unset, got.Rule.Children)
			assert.Equal(t, unset, got.Rule.Ours)
		}
	})
	t.Run("an app that does not ask leaves the rule as it is", func(t *testing.T) {
		t.Parallel()
		given := openingAtAcme(openingRule(`{"ways":["password"]}`))
		assert.Equal(t, given.Rule, stricter(openingDashboards, given, since).Rule)
	})
	t.Run("a project's app changes no rule", func(t *testing.T) {
		t.Parallel()
		board := openingBoard
		board.TwoSteps = true
		given := openingAtHome()
		assert.Equal(t, given.Rule, stricter(board, given, 0).Rule)
	})
}

func TestWithTwoSteps(t *testing.T) {
	t.Parallel()

	const alone = `{"address":"any","two_steps":true}`
	for name, c := range map[string]struct{ raw, want string }{
		"none":         {``, alone},
		"null":         {`null`, alone},
		"an empty one": {`{}`, alone},
		"one with ways and a network": {
			`{"ways":["passkey"],"networks":["192.0.2.0/24"],"address":"on_our_domains"}`,
			`{"ways":["passkey"],"networks":["192.0.2.0/24"],"address":"on_our_domains","two_steps":true}`,
		},
		"one that asks already": {
			`{"two_steps":true,"idle_seconds":60}`, `{"two_steps":true,"idle_seconds":60,"address":"any"}`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := withTwoSteps(json.RawMessage(c.raw))
			assert.JSONEq(t, c.want, string(got))
			rule, err := door.Read(got)
			require.NoError(t, err)
			assert.True(t, rule.TwoSteps)
		})
	}
	for _, raw := range []string{`{"ways":1}`, `{"unknown":true}`, `{`} {
		t.Run("unreadable: "+raw, func(t *testing.T) {
			t.Parallel()
			got := withTwoSteps(json.RawMessage(raw))
			assert.Equal(t, raw, string(got))
			_, err := door.Read(got)
			assert.Error(t, err)
		})
	}
}

func TestOwnSecondStep(t *testing.T) {
	t.Parallel()

	authenticator := openingHas(door.HeldAuthenticator, "")
	code := openingShows(identity.WayAuthenticator, "", openingMinute)
	allowed := func(ways ...string) openingWith {
		return func(v *identity.Visitor) { v.Project.Allowed = ways }
	}
	atProvider := func(twoSteps bool) openingWith {
		return func(v *identity.Visitor) {
			v.Identifiers = append(v.Identifiers, identity.Identifier{
				ID: "account", UserID: "alice", Kind: identity.KindProvider, Source: "google", Value: "subject-1",
				Use: identity.ForSignIn, State: identity.IdentifierActive,
			})
			v.Proofs = append(v.Proofs, identity.SessionProof{
				SID: "session", Way: identity.WayProvider, Source: "google", IdentifierID: "account", TwoSteps: twoSteps,
				ProvedAtMs: openingNow - openingMinute,
			})
		}
	}
	codeToWork := openingShows(identity.WayEmailCode, "work", openingMinute)
	const toAdd = "passkey + or authenticator +"
	for _, c := range []struct {
		name string
		with []openingWith
		want []string
	}{
		{"a passkey", []openingWith{openingShows(identity.WayPasskey, "key", openingMinute)}, []string{}},
		{
			"a passkey that was only touched, beside every other way that signs them in",
			[]openingWith{openingTouched},
			[]string{"password or passkey or email_code home or " + toAdd},
		},
		{
			"the same with an authenticator on the account",
			[]openingWith{openingTouched, authenticator},
			[]string{"password or passkey or email_code home or authenticator"},
		},
		{"a passkey that was only touched, and a password", []openingWith{openingTouched, openingByPassword()}, []string{}},
		{"a passkey that was only touched, and an authenticator", []openingWith{openingTouched, authenticator, code}, []string{}},
		{"a provider's account, whatever it says of steps", []openingWith{atProvider(true)}, []string{toAdd}},
		{"a provider's account in one step", []openingWith{atProvider(false)}, []string{toAdd}},
		{"a password and an authenticator", []openingWith{authenticator, openingByPassword(), code}, []string{}},
		{
			"a password and a recovery code",
			[]openingWith{authenticator, openingByPassword(), openingShows(identity.WayRecoveryCode, "", openingMinute)},
			[]string{},
		},
		{"a password alone", []openingWith{openingByPassword()}, []string{toAdd}},
		{
			"two first steps are not two steps",
			[]openingWith{openingByPassword(), openingShows(identity.WayEmailCode, "home", openingMinute)},
			[]string{toAdd},
		},
		{"a password, with an authenticator on the account", []openingWith{authenticator, openingByPassword()}, []string{"authenticator"}},
		{
			"every way they have of their own is offered, once",
			[]openingWith{
				openingHas(door.HeldRecoveryCodes, ""), authenticator, openingHas(door.HeldPasskey, "one"),
				openingHas(door.HeldPasskey, "two"), openingByPassword(),
			},
			[]string{"passkey or authenticator or recovery_code"},
		},
		{
			"an authenticator that is a company's does not count and is not offered",
			[]openingWith{authenticator, openingMarked(door.HeldAuthenticator), openingByPassword(), code},
			[]string{toAdd},
		},
		{
			"a company's sign-in in two steps does not count for somebody with a way of their own",
			[]openingWith{openingBySignIn(true), openingByPassword()},
			[]string{toAdd},
		},
		{"only authenticators may be added", []openingWith{
			allowed(identity.WayPassword, identity.WayAuthenticator), openingByPassword(),
		}, []string{"authenticator +"}},
		{"a passkey they have, where the project has none any more", []openingWith{
			allowed(identity.WayPassword, identity.WayAuthenticator), openingHas(door.HeldPasskey, "key"), openingByPassword(),
		}, []string{"authenticator +"}},
		{"nothing allowed", []openingWith{allowed(identity.WayPassword), openingByPassword()}, []string{"nothing would do"}},
		{
			"an account only a company opens, by its sign-in in two steps",
			[]openingWith{openingHeldByAcme, openingBySignIn(true)},
			[]string{},
		},
		{"the same by a code and the company's authenticator", []openingWith{openingHeldByAcme, codeToWork, code}, []string{}},
		{"the same by a code alone", []openingWith{openingHeldByAcme, codeToWork}, []string{"authenticator"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, openingSay(ownSecondStep(openingAtHome(c.with...))))
		})
	}
}

// Open is open for an app that takes a sign-in of any age.
func (s *Service) Open(a identity.App, lines []identity.AppAccess, token identity.Claims, v identity.Visitor, groups []string) identity.Opening {
	return Open(a, lines, token, v, groups, 0).Opening
}
