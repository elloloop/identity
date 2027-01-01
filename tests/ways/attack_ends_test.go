//go:build e2e

package ways

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

const (
	// attackByTime is who ends what ran out, and attackByToken begins the name of a renewal token that was used twice.
	attackByTime  = "system"
	attackByToken = "the refresh token "
)

// attackEnding is a scene in which sessions are open, and what ends some of them.
type attackEnding struct {
	// end ends them, and by is who the audit list then says did.
	end func()
	by  string
	// over are the devices whose session ends.
	over []*Device
	// robot is a non-human identity whose session ends.
	robot *NonHuman
	// app is what somebody was inside of, where the reason ends no session but what a company let them open.
	app *Inside
}

// attackEndWay is one way to cause a reason that sessions end for.
type attackEndWay struct {
	needs []Option
	ready func(w *World) attackEnding
}

// attackEndWays are the reasons a session ends for, each with a way to cause it.
func attackEndWays() map[string]attackEndWay {
	return map[string]attackEndWay{
		"signed_out":            {ready: attackEndsHere},
		"signed_out_elsewhere":  {ready: attackEndsElsewhere},
		"signed_out_everywhere": {ready: attackEndsEverywhere},
		"expired":               {ready: attackEndsByTime},
		"idle":                  {ready: attackEndsUnused},
		"renewal_reused":        {ready: attackEndsByACopy},
		"password_changed":      {ready: attackEndsByAPassword},
		"ways_changed":          {ready: attackEndsByAWay},
		"account_reset":         {needs: attackedMayMakeAccounts(), ready: attackEndsByAReset},
		"account_released":      {ready: attackEndsByARelease},
		"account_merged":        {needs: []Option{mergeOn()}, ready: attackEndsByAMerge},
		"account_closed":        {ready: attackEndsByClosing},
		"account_suspended":     {ready: attackEndsBySuspending},
		"way_taken_back":        {ready: attackEndsByTheDomain},
		"attached_removed":      {needs: attackedMayMakeAccounts(), ready: attackEndsByWhatIsAttached},
		"by_staff":              {ready: attackEndsByStaff},
		"rule_changed":          {ready: attackEndsByARule},
		"tenant_suspended":      {ready: attackEndsWithTheCompany},
		"access_changed":        {ready: attackEndsByTheProject},
		"key_stopped":           {ready: attackEndsWithAKey},
		"way_unknown":           {ready: attackEndsFromBefore},
	}
}

// attackEndsAll takes each way, and reads what the audit list and the device say.
func attackEndsAll(t *testing.T) {
	ways := attackEndWays()
	for _, why := range identity.EndReasons {
		if _, caused := ways[why]; !caused {
			t.Errorf("a session may end for %q, and nothing causes that", why)
		}
	}
	for _, why := range slices.Sorted(maps.Keys(ways)) {
		if !slices.Contains(identity.EndReasons, why) {
			t.Errorf("a way ends sessions for %q, which is no reason they may end for", why)
		}
		t.Run(why, func(t *testing.T) {
			t.Parallel()
			w := New(t, ways[why].needs...)
			ways[why].ready(w).happens(w, why)
		})
	}
}

// attackAtRest reads something together with the sessions that are live, and returns those. The service ends by itself what
// is over, so it reads again where one ended meanwhile.
func attackAtRest(w *World, read func()) map[string]string {
	w.T.Helper()
	for {
		live := attackLiveSessions(w)
		read()
		if maps.Equal(live, attackLiveSessions(w)) {
			return live
		}
	}
}

// happens ends what is open, and checks that there is one line for each session that ended, with why and by whom, and
// none for another.
func (e attackEnding) happens(w *World, why string) {
	w.T.Helper()
	w.Settle()
	before := attackAuditList(w)
	open := attackAtRest(w, func() { before = attackAuditList(w) })
	e.end()
	w.Settle()
	lines := attackLinesSince(w, before)
	still := attackAtRest(w, func() { lines = attackLinesSince(w, before) })
	if e.app != nil {
		e.leavesTheApp(w, why, lines)
		return
	}
	maps.DeleteFunc(open, func(sid, _ string) bool { return still[sid] != "" })
	if len(open) == 0 {
		w.T.Fatalf("no session ended, and one must have for %q", why)
	}
	attackEndsAre(w, lines, open, why, e.by)
	for _, d := range e.over {
		d.Over(why)
	}
	if e.robot != nil {
		_, refused := Try(w, e.robot.Client.GetCurrentUser, &pb.GetCurrentUserRequest{})
		if refused == nil || refused.Code != connect.CodeUnauthenticated {
			w.T.Errorf("the token of a non-human identity whose session ended for %q brings: %s", why, raceWords(refused))
		}
	}
}

// attackEndsAre checks the lines about these sessions, by the account of each: one for every session, and no other.
func attackEndsAre(w *World, lines []attackLine, ended map[string]string, why, by string) {
	w.T.Helper()
	type end struct{ Session, Account, Why, By string }
	var got, want []end
	for _, line := range lines {
		if line.Kind != "session_ended" {
			continue
		}
		if strings.HasPrefix(line.Actor, attackByToken) {
			line.Actor = attackByToken
		}
		got = append(got, end{line.says(w.T, "sid"), line.Target, line.says(w.T, "why"), line.Actor})
	}
	robots := map[string]bool{}
	attackEachSession(w, `SELECT id, identity_kind FROM users`, func(id, kind string) { robots[id] = kind == "non_human" })
	for sid, account := range ended {
		reason := why
		if why == "expired" || why == "idle" { // Both pass in the same weeks, and each kind of session ends its own way.
			reason = "expired"
			if robots[account] {
				reason = "idle"
			}
		}
		want = append(want, end{sid, account, reason, by})
	}
	bySession := func(a, b end) int { return cmp.Compare(a.Session, b.Session) }
	slices.SortFunc(got, bySession)
	slices.SortFunc(want, bySession)
	Equal(w.T, "the lines that say which sessions ended for "+why, got, want)
	attackEndsSaid(w)
}

// leavesTheApp checks the line about somebody who is inside an app no more, and that nothing else of theirs ended.
func (e attackEnding) leavesTheApp(w *World, why string, lines []attackLine) {
	w.T.Helper()
	Equal(w.T, "that somebody is inside an app they were put out of", appIsIn(e.app), false)
	closed := 0
	for _, line := range lines {
		switch line.Kind {
		case "app_closed":
			closed++
			Equal(w.T, "why somebody was put out of an app", line.says(w.T, "why"), why)
			Equal(w.T, "who was put out of an app", line.Actor, e.by)
			Equal(w.T, "which app somebody was put out of", line.Target, e.app.App.Client.GetClientId())
		case "session_ended":
			w.T.Errorf("a session ended for %q, and only an app had to close", line.says(w.T, "why"))
		}
	}
	Equal(w.T, "how many lines say that an app closed", closed, 1)
	e.app.Device.Works()
}

// attackLiveSessions are the sessions that are open, with the account of each.
func attackLiveSessions(w *World) map[string]string {
	w.T.Helper()
	live := map[string]string{}
	attackEachSession(w, `SELECT sid, user_id FROM sessions WHERE revoked_at_ms = 0`, func(sid, userID string) { live[sid] = userID })
	return live
}

// attackEndsSaid checks every session that is over: its row says why it ended, and the audit list says the same once.
func attackEndsSaid(w *World) {
	w.T.Helper()
	attackEachSession(w, `
		SELECT s.sid, s.ended_why || ' in its row, and in the audit list ' || COALESCE(string_agg(a.details->>'why', ' and '), 'nothing')
		FROM sessions s
		LEFT JOIN audit_events a ON a.project_id = s.project_id AND a.event_type = 'session_ended' AND a.details->>'sid' = s.sid
		WHERE s.revoked_at_ms <> 0
		GROUP BY s.project_id, s.sid, s.ended_why
		HAVING s.ended_why = '' OR COALESCE(string_agg(a.details->>'why', ' and '), '') <> s.ended_why`,
		func(sid, says string) { w.T.Errorf("the session %s ended for %s", sid, says) })
}

// attackEachSession reads two texts of every session that a query finds.
func attackEachSession(w *World, query string, found func(sid, says string)) {
	w.T.Helper()
	w.Database.ask(func(ctx context.Context, conn *pgx.Conn) error {
		rows, err := conn.Query(ctx, query)
		if err != nil {
			return fmt.Errorf("read the sessions: %w", err)
		}
		var sid, says string
		_, err = pgx.ForEachRow(rows, []any{&sid, &says}, func() error {
			found(sid, says)
			return nil
		})
		if err != nil {
			return fmt.Errorf("read the sessions: %w", err)
		}
		return nil
	})
}

// attackTwoDevices is somebody who is signed in at home and somewhere else.
func attackTwoDevices(w *World) (home, away *Device) {
	w.T.Helper()
	alice := w.Person("alice@example.com")
	home = alice.SignUp()
	w.Pass(codeEvery)
	away = alice.Device("Library")
	away.SignIn(alice.Code("alice@example.com"))
	return home, away
}

func attackEndsHere(w *World) attackEnding {
	home, away := attackTwoDevices(w)
	return attackEnding{end: away.SignOut, by: home.Person.ID, over: []*Device{away}}
}

func attackEndsElsewhere(w *World) attackEnding {
	home, away := attackTwoDevices(w)
	left := attackSession(away).GetSessionId()
	home.Recently()
	return attackEnding{by: home.Person.ID, over: []*Device{away}, end: func() {
		Do(w, home.RevokeSession, &pb.RevokeSessionRequest{SessionId: left})
	}}
}

func attackEndsEverywhere(w *World) attackEnding {
	home, away := attackTwoDevices(w)
	home.Recently()
	return attackEnding{by: home.Person.ID, over: []*Device{home, away}, end: func() {
		Do(w, home.SignOutEverywhere, &pb.SignOutEverywhereRequest{})
	}}
}

// attackEndsByTime leaves a session alone for longer than its renewal token lasts, which is a week.
func attackEndsByTime(w *World) attackEnding {
	home, away := attackTwoDevices(w)
	return attackEnding{end: func() { w.Pass(8 * Day) }, by: attackByTime, over: []*Device{home, away}}
}

// attackEndsUnused leaves a non-human identity alone while whoever made it goes on working.
func attackEndsUnused(w *World) attackEnding {
	acme := raceAcme(w)
	robot := acme.Admin().AddNonHuman("Deploys")
	robot.SignIn()
	return attackEnding{by: attackByTime, robot: robot, end: func() {
		w.Pass(4 * Day)
		acme.Founder.Renew()
		w.Pass(4 * Day)
	}}
}

// attackEndsByACopy sends a renewal token that was used a while ago, as whoever copied it does.
func attackEndsByACopy(w *World) attackEnding {
	_, away := attackTwoDevices(w)
	copied := away.Refresh
	away.Renew()
	away.Renew() // So nobody can take its first answer for a lost one.
	w.Pass(attackSignReplay + time.Second)
	return attackEnding{by: attackByToken, over: []*Device{away}, end: func() {
		Refused(w, away.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: copied}, connect.CodeUnauthenticated, refusal.RefreshTokenReplay)
	}}
}

func attackEndsByAPassword(w *World) attackEnding {
	home, away := attackTwoDevices(w)
	home.SetPassword("Four blue boats at anchor! 7") // That ends both, and signs in at home again.
	w.Pass(codeEvery)
	away.SignIn(home.Person.Code("alice@example.com"))
	home.Recently()
	changed := racePassword(w)
	return attackEnding{by: home.Person.ID, over: []*Device{away, home}, end: func() {
		old, _ := newestKey[Password](home.Person)
		Do(w, home.ChangePassword, &pb.ChangePasswordRequest{CurrentPassword: old.Secret, NewPassword: changed})
	}}
}

// attackEndsByAWay takes the address off an account that alone opened a session of it.
func attackEndsByAWay(w *World) attackEnding {
	const other = "alice@old.example"
	alice := w.Person("alice@example.com", other)
	home := alice.SignUp()
	home.MakePasskey("Laptop")
	home.Add(alice.Code(other))
	w.Pass(codeEvery)
	away := alice.Device("Library")
	away.SignIn(alice.Code(other))
	home.Renew()
	home.Recently()
	return attackEnding{by: alice.ID, over: []*Device{away}, end: func() {
		Do(w, home.RemoveIdentifier, &pb.RemoveIdentifierRequest{IdentifierId: home.Has(other).GetId()})
	}}
}

func attackEndsByAReset(w *World) attackEnding {
	acme := raceAcme(w)
	evan := attachedMade(acme, "evan")
	w.Pass(codeEvery)
	admin := acme.Admin()
	return attackEnding{by: acme.Founder.Person.ID, over: []*Device{evan.desk}, end: func() {
		Do(w, admin.ResetManagedAccount, &pb.ResetManagedAccountRequest{
			TenantId: acme.ID, UserId: evan.ID, DeliveryAddress: "alice@acme.example",
		})
	}}
}

// attackEndsByARelease has a company let an account go that was made with its address, as whoever has it asked.
func attackEndsByARelease(w *World) attackEnding {
	acme := arrivalComes(w)
	dave := w.Person("dave@acme.example", "dave@example.com")
	desk := dave.SignUp()
	desk.Join(acme)
	own := desk.Add(dave.Code("dave@example.com"))
	w.Pass(codeEvery)
	attackedAsksRelease(desk, dave.Code("dave@example.com"), own.GetId())
	admin := acme.Admin()
	return attackEnding{by: acme.Founder.Person.ID, over: []*Device{desk}, end: func() {
		Do(w, admin.ReleaseAccount, &pb.ReleaseAccountRequest{TenantId: acme.ID, UserId: dave.ID, IdentifierId: own.GetId()})
	}}
}

func attackEndsByAMerge(w *World) attackEnding {
	home := w.Person("alice@example.com").SignUp()
	before := w.Person("alice@old.example")
	away := before.SignUp()
	w.Pass(codeEvery)
	home.Recently()
	proof := home.Shown(before.Code("alice@old.example"))
	return attackEnding{by: home.Person.ID, over: []*Device{away}, end: func() {
		Do(w, home.MergeAccounts, &pb.MergeAccountsRequest{ProofId: proof})
	}}
}

func attackEndsByClosing(w *World) attackEnding {
	home, away := attackTwoDevices(w)
	home.Recently()
	return attackEnding{by: home.Person.ID, over: []*Device{home, away}, end: func() {
		Do(w, home.DeleteMyAccount, &pb.DeleteMyAccountRequest{})
	}}
}

func attackEndsBySuspending(w *World) attackEnding {
	home, away := attackTwoDevices(w)
	staff := w.Product.Staff(identity.RoleAdmin)
	staff.Recently()
	return attackEnding{by: staff.Person.ID, over: []*Device{home, away}, end: func() {
		Do(w, staff.DeactivateUser, &pb.DeactivateUserRequest{UserId: home.Person.ID})
	}}
}

// attackEndsByTheDomain has a company take back the address that alone opened a session.
func attackEndsByTheDomain(w *World) attackEnding {
	acme := raceAcme(w)
	home := appMember(acme, "carol@example.com", "carol@acme.example")
	w.Pass(codeEvery)
	away := home.Person.Device("Office")
	away.SignIn(home.Person.Code("carol@acme.example"))
	return attackEnding{by: acme.Founder.Person.ID, over: []*Device{away}, end: func() { kindsTakesBack(acme, "carol@acme.example") }}
}

// attackEndsByWhatIsAttached has a company turn off the phones that open the accounts it made.
func attackEndsByWhatIsAttached(w *World) attackEnding {
	acme := raceAcme(w)
	acme.Admin().SetRule(attachedKinds(true, false), Members(Ways(
		pb.Way_WAY_PASSKEY, pb.Way_WAY_PASSWORD, pb.Way_WAY_EMAIL_CODE, pb.Way_WAY_PHONE_CODE)))
	evan := attachedMade(acme, "evan")
	evan.NowReads(attachedNumber)
	evan.attaches(attachedNumber)
	w.Pass(codeEvery)
	away := evan.Device("Phone")
	away.SignIn(evan.Code(attachedNumber))
	admin := acme.Admin()
	return attackEnding{by: acme.Founder.Person.ID, over: []*Device{away}, end: func() { admin.SetRule(attachedKinds(false, false)) }}
}

func attackEndsByStaff(w *World) attackEnding {
	laptop := w.Person("alice@example.com").SignUp()
	laptop.MakePasskey("Laptop")
	robot := laptop.AddNonHuman("Import")
	robot.SignIn()
	staff := w.Product.Staff(identity.RoleAdmin)
	staff.Recently()
	return attackEnding{by: staff.Person.ID, robot: robot, end: func() {
		Do(w, staff.RevokeProjectNonHumanIdentitySessions, &pb.RevokeProjectNonHumanIdentitySessionsRequest{
			ProjectId: w.Product.ID, Request: &pb.RevokeNonHumanIdentitySessionsRequest{NonHumanIdentityId: robot.ID},
		})
	}}
}

// attackEndsByARule makes the door of a company stricter than what somebody opened its app with.
func attackEndsByARule(w *World) attackEnding {
	acme := raceAcme(w)
	in := acme.Founder.Open(acme.Admin().AddApp("Guide", pb.AppKind_APP_KIND_OIDC))
	admin := acme.Admin()
	return attackEnding{by: acme.Founder.Person.ID, app: in, end: func() { admin.SetRule(Members(AskedAgainAfter(12 * time.Hour))) }}
}

func attackEndsWithTheCompany(w *World) attackEnding {
	acme := raceAcme(w)
	robot := acme.Admin().AddNonHuman("Deploys")
	robot.SignIn()
	staff := w.Staffed()
	return attackEnding{by: w.hosting().admin.Person.ID, robot: robot, end: func() {
		Do(w, staff.AdminSuspendTenant, &pb.AdminSuspendTenantRequest{ProjectId: w.Product.ID, TenantId: acme.ID, Reason: "They asked us to"})
	}}
}

// attackEndsByTheProject has a project keep out the domain of somebody who is signed in. Their next renewal finds that.
func attackEndsByTheProject(w *World) attackEnding {
	home := w.Person("alice@throwaway.example").SignUp()
	w.Product.SetSetting("access.blocked_domains", []string{"throwaway.example"})
	return attackEnding{by: attackByTime, over: []*Device{home}, end: func() {
		if _, refused := Try(w, home.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: home.Refresh}); refused == nil {
			w.T.Error("a project keeps a domain out, and somebody on it goes on")
		}
	}}
}

// attackEndsFromBefore has somebody with an address of their own and one of their company's come back with a session that
// does not say which of the two opened it, as those from before proofs were kept do not.
func attackEndsFromBefore(w *World) attackEnding {
	home := appMember(raceAcme(w), "carol@example.com", "carol@acme.example")
	sid := attackSession(home).GetSessionId()
	w.Database.ask(func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, `WITH gone AS (DELETE FROM session_proofs WHERE sid = $1 RETURNING project_id, sid, proved_at_ms)
			INSERT INTO session_proofs (project_id, sid, attempt_id, way, proved_at_ms)
			SELECT project_id, sid, 'from before', 'earlier', min(proved_at_ms) FROM gone GROUP BY project_id, sid`, sid)
		return err
	})
	return attackEnding{by: attackByTime, over: []*Device{home}, end: func() {
		Refused(w, home.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: home.Refresh}, connect.CodeUnauthenticated, refusal.SessionOver)
	}}
}

func attackEndsWithAKey(w *World) attackEnding {
	acme := raceAcme(w)
	robot := acme.Admin().AddNonHuman("Deploys")
	robot.SignIn()
	admin := acme.Admin()
	return attackEnding{by: acme.Founder.Person.ID, robot: robot, end: func() {
		Do(w, admin.RevokeNonHumanIdentityKey, &pb.RevokeNonHumanIdentityKeyRequest{
			NonHumanIdentityId: robot.ID, KeyId: robot.keys[0].ID,
		})
	}}
}

// attackEndsTwice has somebody sign out at the moment one of the staff switches their account off. The session ends for
// whichever came first, and that is in the audit list once.
func attackEndsTwice(t *testing.T) {
	w := New(t)
	home, away := attackTwoDevices(w)
	staff := w.Product.Staff(identity.RoleAdmin)
	staff.Recently()
	w.Settle()
	open, before := attackLiveSessions(w), attackAuditList(w)
	AtOnce(w, 2, func(i int) *Refusal {
		if i == 0 {
			_, refused := Try(w, away.Logout, &pb.LogoutRequest{RefreshToken: away.Refresh})
			return refused
		}
		_, refused := Try(w, staff.DeactivateUser, &pb.DeactivateUserRequest{UserId: home.Person.ID})
		return refused
	})
	w.Settle()
	ended := map[string]string{}
	for _, line := range attackLinesSince(w, before) {
		if line.Kind != "session_ended" {
			continue
		}
		sid := line.says(t, "sid")
		if ended[sid] != "" {
			t.Errorf("one session ended twice: for %s, and for %s", ended[sid], line.says(t, "why"))
		}
		ended[sid] = line.says(t, "why")
		if by := map[string]string{"signed_out": home.Person.ID, "account_suspended": staff.Person.ID}[ended[sid]]; line.Actor != by {
			t.Errorf("a session ended for %s, by %q and not by %q", ended[sid], line.Actor, by)
		}
	}
	still := attackLiveSessions(w)
	for sid, userID := range open {
		if userID == home.Person.ID && (still[sid] != "" || ended[sid] == "") {
			t.Errorf("a session of an account that was switched off is open: %t, and the audit list says it ended for %q", still[sid] != "", ended[sid])
		}
	}
	attackEndsSaid(w)
}

// attackEndsAHundred signs somebody in on a hundred devices and out everywhere. Each session has its own line.
func attackEndsAHundred(t *testing.T) {
	const devices = 100
	w := New(t, raceRoom())
	alice := w.Person("alice@example.com")
	home := alice.SignUp()
	const secret = "Four blue boats at anchor! 7"
	key := home.SetPassword(secret)
	over := []*Device{home}
	for i := len(over); i < devices; i++ {
		d := alice.Device(fmt.Sprintf("Device %d", i))
		d.SignIn(key)
		over = append(over, d)
	}
	home.Recently()
	w.Settle()
	open, before := attackLiveSessions(w), attackAuditList(w)
	maps.DeleteFunc(open, func(_, userID string) bool { return userID != alice.ID })
	Equal(t, "how many sessions one person has", len(open), devices)
	Do(w, home.SignOutEverywhere, &pb.SignOutEverywhereRequest{Password: secret})
	w.Settle()
	attackEndsAre(w, attackLinesSince(w, before), open, "signed_out_everywhere", alice.ID)
	for _, d := range []*Device{over[0], over[devices/2], over[devices-1]} {
		d.Over("signed_out_everywhere")
	}
}

// attackEndsUnwritten signs out while no line can be written. The session goes on, and ends once the line can be.
func attackEndsUnwritten(t *testing.T) {
	w := New(t)
	home, away := attackTwoDevices(w)
	mend := attackLineFails(w, "session_ended")
	_, here := Try(w, away.Logout, &pb.LogoutRequest{RefreshToken: away.Refresh})
	home.Recently()
	_, everywhere := Try(w, home.SignOutEverywhere, &pb.SignOutEverywhereRequest{})
	mend()
	if here == nil || everywhere == nil {
		t.Errorf("somebody was told that they signed out, and nothing could say so: here %s, everywhere %s", raceWords(here), raceWords(everywhere))
	}
	home.Works()
	away.Works()
	away.SignOut()
	away.Over("signed_out")
	attackEndsSaid(w)
}
