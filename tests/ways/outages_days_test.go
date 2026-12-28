//go:build e2e

package ways

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/settings"
)

const (
	// outageDays is how long nobody calls the product, which is longer than all that ends by itself here lasts.
	outageDays = 100
	// outageAuditDays is how long this product keeps its audit list, which is the shortest a product may.
	outageAuditDays = 30
	// outageRoom is what lies between the last call and the first day, so that no day begins on the very moment that
	// something is over.
	outageRoom = 10 * time.Minute
)

// outageEnding is something that is over by itself once its time has come.
type outageEnding struct {
	what string
	at   time.Time
	over func() bool
}

// outageQuiet is a product that nobody calls any more, with one of each thing that ends by itself.
type outageQuiet struct {
	w    *World
	acme *Company
	// frank is a guest of Acme by the address guest, until ends. He has a passkey as well.
	frank   *Person
	guest   string
	ends    time.Time
	passkey *Passkey
	// evan works on an account that Acme made, and attached his own phone to it.
	evan    *Person
	endings []outageEnding
}

// newOutageQuiet has people do what they do, and then leave.
func newOutageQuiet(t *testing.T, more ...Option) *outageQuiet {
	t.Helper()
	options := append(attackedMayMakeAccounts(),
		Set("ways.times.audit_kept_days", outageAuditDays),
		Set("ways.times.setup_code_seconds", int64(2*Day/time.Second)),
		Set("recovery_emails.enabled", true),
	)
	w := New(t, append(options, more...)...)
	q := &outageQuiet{w: w, acme: w.Company("Acme", w.Person("bob@acme.example"), "acme.example"), guest: "frank@example.com"}
	q.acme.Admin().SetRule(func(r *pb.TenantRule) { r.GuestsEndAfterDays = 30 })
	q.visits()
	q.leaves()
	q.lists()
	return q
}

// visits lets Frank in as a guest, for thirty days.
func (q *outageQuiet) visits() {
	w := q.w
	w.T.Helper()
	q.frank = w.Person(q.guest)
	phone := q.frank.SignUp()
	q.passkey = phone.MakePasskey("Phone")
	w.Pass(codeEvery)
	place := phone.Accept(q.acme.Admin().Invite(q.guest, guestPlace), q.frank.Code(q.guest))
	phone.Renew()
	q.ends = place.GetEndsAt().AsTime()
	of := "user_id = '" + q.frank.ID + "'"
	q.endings = append(
		q.endings,
		outageEnding{"the place of a guest", q.ends, func() bool {
			return w.Database.Kept("tenant_memberships", of+" AND status = '"+identity.PlacePaused+
				"' AND paused_reason = '"+identity.PausedEnded+"'") == 1
		}},
		outageEnding{"the time in which a guest hears nothing of the end", q.ends.Add(-7 * Day), func() bool {
			return len(guestHeard(w, "member.ends_soon", q.frank)) > 0 || guestMailed(w, q.guest, "place_ends_soon") > 0
		}},
		outageEnding{"a session that nobody renews", w.Clock.Now().Add(7 * Day), func() bool {
			return w.Database.Kept("sessions", of+" AND revoked_at_ms = 0") == 0
		}},
	)
}

// leaves has somebody say that an invitation was not wanted, Evan attach a phone he will not use, and Ivy close her
// account.
func (q *outageQuiet) leaves() {
	w := q.w
	w.T.Helper()
	unwanted := q.acme.Admin().Invite("gail@example.com", guestPlace)
	mailReports(w.Product, unwanted)
	q.endings = append(q.endings, outageEnding{"the report of an invitation", w.Clock.Now().Add(30 * Day), func() bool {
		return w.Database.Kept("invitation_reports", "invitation_id = '"+unwanted.ID+"'") == 0
	}})

	q.evan = attackedAttaches(q.acme, "evan", attackedNumber).evan
	q.endings = append(q.endings, outageEnding{"an attached phone", w.Clock.Now().Add(90 * Day), func() bool {
		return w.Database.Kept("attached_logins", "user_id = '"+q.evan.ID+"'") == 0
	}})

	ivy := w.Person("ivy@example.com").SignUp()
	closing := Do(w, ivy.DeleteMyAccount, &pb.DeleteMyAccountRequest{Reason: "I have no use for it any more"})
	q.endings = append(q.endings, outageEnding{
		"an account that was closed", time.UnixMilli(closing.GetDeletionScheduledAtMs()),
		func() bool { return w.Database.Kept("users", "id = '"+ivy.Person.ID+"'") == 0 },
	})
}

// lists looks at what the audit list has of all this.
func (q *outageQuiet) lists() {
	w := q.w
	w.T.Helper()
	w.Settle()
	last := w.Clock.Now()
	of := "project_id = '" + w.Product.ID + "' AND occurred_at_ms <= " + strconv.FormatInt(last.UnixMilli(), 10)
	all := w.Database.Kept("audit_events", of)
	kept := last.Add(outageAuditDays * Day)
	q.endings = append(
		q.endings,
		outageEnding{"the first line of the audit list", kept, func() bool { return w.Database.Kept("audit_events", of) < all }},
		outageEnding{"the last of those lines", kept, func() bool { return w.Database.Kept("audit_events", of) == 0 }},
	)
}

// passes lets a hundred days go by, some at a time, and checks that each thing is over with the first work that is done
// after its time has come, and with none before.
func (q *outageQuiet) passes(each int, goBy func(day int)) {
	w := q.w
	w.T.Helper()
	w.Pass(outageRoom)
	for _, one := range q.endings {
		if one.over() {
			w.T.Fatalf("%s is over before a day went by, so its end would show nothing", one.what)
		}
	}
	began := w.Clock.Now()
	over := make([]int, len(q.endings))
	for day := each; day <= outageDays; day += each {
		goBy(day)
		for i, one := range q.endings {
			if over[i] == 0 && one.over() {
				over[i] = day
			}
		}
	}
	step := Span(each) * Day
	for i, one := range q.endings {
		due := int((one.at.Sub(began)+step-1)/step) * each
		Equal(w.T, "the day on which "+one.what+" is over", over[i], due)
	}
	q.toldOnce()
}

// toldOnce checks that whoever is told of an end is told once.
func (q *outageQuiet) toldOnce() {
	w := q.w
	w.T.Helper()
	for _, kind := range []string{"member.ends_soon", "member.ended"} {
		Equal(w.T, "how often the product hears "+kind+" of the guest", len(guestHeard(w, kind, q.frank)), 1)
	}
	for _, kind := range []string{"place_ends_soon", "place_ended"} {
		Equal(w.T, "how many letters "+kind+" the guest gets", guestMailed(w, q.guest, kind), 1)
	}
	Equal(w.T, "how many lines say that the phone is gone",
		w.Database.Kept("audit_events", "event_type = 'attached_removed' AND target = '"+q.evan.ID+"'"), 1)
	outageOnce(w)
	raceNothingBroke(w)
}

// outageEachOnItsDay lets the days go by one at a time, and comes back on some of them with what is good on one day
// and not on the next.
func outageEachOnItsDay(t *testing.T) {
	t.Helper()
	q := newOutageQuiet(t)
	comes := q.comesBack()
	q.passes(1, func(day int) {
		q.w.Pass(Day)
		if come, does := comes[day]; does {
			come()
		}
	})
}

// comesBack makes what only shows its age to whoever uses it, and returns what is done with it on which day: two codes
// that last two days, an invitation and a hold that last seven, and a key that is too old after ninety.
func (q *outageQuiet) comesBack() map[int]func() {
	w, acme := q.w, q.acme
	w.T.Helper()
	lena, nils := kindsMakes(acme, "lena"), kindsMakes(acme, "nils")
	early, late := kindsHands(acme.Admin(), lena), kindsHands(acme.Admin(), nils)
	invited := acme.Admin().Invite("hugo@example.com", guestPlace)
	robot := acme.Admin().AddNonHuman("Deploys")

	const own, back = "grace@example.com", "grace@example.org"
	grace := w.Person(own, back)
	laptop := grace.SignUp()
	Do(w, laptop.AddIdentifier, &pb.AddIdentifierRequest{
		ProofId: laptop.Shown(grace.Code(back)), Use: pb.IdentifierUse_IDENTIFIER_USE_RECOVERY,
	})
	name := laptop.Has(own).GetId()
	w.Pass(codeEvery)
	held := grace.Device("Phone")
	held.SignIn(grace.Code(back))

	return map[int]func(){
		1: func() { kindsSetsUp(lena.Device("Laptop"), kindsSetUp(early, lena.name, kindsSecret)) },
		2: func() { kindsWrongCode(nils.Device("Laptop"), nils.name, late) },
		6: func() {
			Equal(w.T, "an invitation of six days", guestPage(w, invited.Token).GetStatus(), identity.InvitationPending)
			held.Renew()
			attackedCannotChange(held, name, connect.CodeFailedPrecondition, refusal.CallerInHold)
		},
		7: func() {
			Equal(w.T, "an invitation of seven days", guestPage(w, invited.Token).GetStatus(), guestExpired)
			held.Recently()
			held.MakePasskey("Phone")
		},
		89: func() { robot.SignInTo(acme) },
		90: func() { nonHumanRefused(robot, acme, refusal.KeyStopped) },
	}
}

// outageTwoSweepAtOnce has two services find the same things over at the same moment, every day.
func outageTwoSweepAtOnce(t *testing.T) {
	t.Helper()
	q := newOutageQuiet(t, Servers(2))
	q.passes(1, func(int) {
		q.w.Clock.Pass(Day)
		outageAllWork(q.w)
		q.w.Settle()
	})
}

// outageAllWork has every service of a World do the work that is due at the same moment, as their timers may.
func outageAllWork(w *World) {
	w.T.Helper()
	nodes := w.running()
	for i, err := range AtOnce(w, len(nodes), func(i int) error { return outageWork(w, nodes[i]) }) {
		if err != nil {
			w.T.Errorf("service %d of %d could not do its work beside the others: %v", i, len(nodes), err)
		}
	}
}

// outageWeekOff has the work that is due done once a week only. What is over is over for whoever asks, also before
// anything wrote that it is.
func outageWeekOff(t *testing.T) {
	t.Helper()
	const off = 7
	q := newOutageQuiet(t)
	w := q.w
	came := false
	q.passes(off, func(int) {
		w.Clock.Pass(off * Day)
		if late := w.Clock.Now().Sub(q.ends); late > 0 && late < off*Day {
			came = true
			tablet := q.frank.Device("Tablet")
			tablet.SignIn(q.passkey) // A code would come by mail, which is work that is due as well.
			tablet.CannotEnter(q.acme, refusal.EntryEnded)
			Equal(t, "how many places nothing had written an end for yet, when the guest was told of it",
				w.Database.Kept("tenant_memberships", "user_id = '"+q.frank.ID+"' AND status = '"+identity.PlaceActive+"'"), 1)
		}
		w.Settle()
	})
	Equal(t, "whether the guest came in the week in which the place ended", came, true)
}

// outageNewDigestKey gives a product a new key for its digests. For ninety days a digest of the old one still finds
// its address. Those who did not prove theirs again by then lose it, and the place that hangs on it.
func outageNewDigestKey(t *testing.T) {
	t.Helper()
	r := newProductsRoom(t)
	w := r.w
	Do(w, w.Staffed().AdminSetProjectSecret, &pb.AdminSetProjectSecretRequest{ProjectId: w.Product.ID, Name: settings.SecretAddressKey})
	w.Pass(codeEvery)
	r.proves(r.bob)

	of := func(who *productsTalker) string { return "user_id = '" + who.Person.ID + "'" }
	stands := func(day int, old bool) {
		t.Helper()
		on := " on day " + strconv.Itoa(day)
		for _, who := range r.people {
			has := old || who == r.bob
			paused := of(who) + " AND status = '" + identity.PlacePaused + "' AND paused_reason = '" + identity.PausedTakenBack + "'"
			Equal(t, "whether "+who.alias+" has a work address"+on,
				w.Database.Kept("identifiers", of(who)+" AND kind = 'email' AND state <> 'taken_back'") == 1, has)
			Equal(t, "whether the place of "+who.alias+" is paused"+on, w.Database.Kept("tenant_memberships", paused) == 1, !has)
			heard := 0
			if !has {
				heard = 1
			}
			Equal(t, "how often the product heard that the place of "+who.alias+" is paused"+on,
				len(guestHeard(w, "member.paused", who.Person)), heard)
		}
		Equal(t, "whether the old key is still there"+on,
			w.Database.Kept("projects", "id = '"+w.Product.ID+"' AND config_json->'address_keys'->>'before_key_enc' <> ''") == 1, old)
	}
	stands(0, true)
	w.Pass(89 * Day)
	stands(89, true)
	w.Pass(Day)
	stands(90, false)
	w.Pass(Day)
	stands(91, false)
	raceNothingBroke(w)
}

// outageSeed is a table that grows with use, and how some rows are put in it: $1 is the product, $2 what their keys
// begin with, $3 when they were written and $4 how many they are.
type outageSeed struct{ table, key, insert string }

var outageSeeds = []outageSeed{
	{"audit_events", "id", `
		INSERT INTO audit_events (id, project_id, event_type, success, occurred_at_ms)
		SELECT $2::text || n, $1::text, 'session_ended', true, $3::bigint FROM generate_series(1, $4::int) n`},
	{"event_deliveries", "event_id", `
		INSERT INTO event_deliveries (event_id, subscription_id, project_id, payload, created_at_ms, next_try_at_ms, delivered_at_ms)
		SELECT $2::text || n, 'none', $1::text, '{}', $3::bigint, $3::bigint, $3::bigint FROM generate_series(1, $4::int) n`},
	{"client_requests", "client_request_id", `
		INSERT INTO client_requests (project_id, user_id, procedure, client_request_id, result_id, request_digest, created_at_ms)
		SELECT $1::text, 'nobody', 'none', $2::text || n, 'none', '', $3::bigint FROM generate_series(1, $4::int) n`},
	{"outgoing_messages", "id", `
		INSERT INTO outgoing_messages (id, project_id, kind, channel, to_digest, language, created_at_ms, sent_at_ms)
		SELECT $2::text || n, $1::text, 'account_closed', 'mail', '', 'en', $3::bigint, $3::bigint FROM generate_series(1, $4::int) n`},
}

// outageShares gives a product far more rows than one sweep takes, all of them long past their time, and has two
// services sweep them. No statement holds more than a thousand of them, as others wait for what it holds.
func outageShares(t *testing.T) {
	t.Helper()
	const old, fresh, most = 2_500, 10, 1_000
	w := New(t, Servers(2))
	outageRuns(
		w,
		`CREATE SCHEMA outage`,
		`CREATE TABLE outage.deleted (of_table TEXT NOT NULL, gone BIGINT NOT NULL)`,
		`CREATE FUNCTION outage.counts() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$
			BEGIN INSERT INTO outage.deleted SELECT TG_TABLE_NAME, count(*) FROM gone; RETURN NULL; END $$`,
	)
	for _, seed := range outageSeeds {
		outageRuns(w, `CREATE TRIGGER outage_counts AFTER DELETE ON `+seed.table+`
			REFERENCING OLD TABLE AS gone FOR EACH STATEMENT EXECUTE FUNCTION outage.counts()`)
		seed.puts(w, "old-", w.Clock.Now().Add(-500*Day), old)
		seed.puts(w, "fresh-", w.Clock.Now().Add(-time.Hour), fresh)
	}

	outageAllWork(w)
	w.Settle()

	for _, seed := range outageSeeds {
		var largest, all int
		w.Database.ask(func(ctx context.Context, conn *pgx.Conn) error {
			const deleted = `SELECT coalesce(max(gone), 0), coalesce(sum(gone), 0)::bigint FROM outage.deleted WHERE of_table = $1`
			return conn.QueryRow(ctx, deleted, seed.table).Scan(&largest, &all)
		})
		if largest > most {
			t.Errorf("one statement deleted %d rows of %s, and may delete %d", largest, seed.table, most)
		}
		Equal(t, "how many rows of "+seed.table+" were deleted in all", all, old)
		Equal(t, "how many of them are left", w.Database.Kept(seed.table, seed.key+" LIKE 'old-%'"), 0)
		Equal(t, "how many are left whose time has not come", w.Database.Kept(seed.table, seed.key+" LIKE 'fresh-%'"), fresh)
	}
	raceNothingBroke(w)
}

// puts writes n rows with the time they were written at.
func (s outageSeed) puts(w *World, key string, at time.Time, n int) {
	w.T.Helper()
	w.Database.ask(func(ctx context.Context, conn *pgx.Conn) error {
		if _, err := conn.Exec(ctx, s.insert, w.Product.ID, key, at.UnixMilli(), n); err != nil {
			return fmt.Errorf("filling %s: %w", s.table, err)
		}
		return nil
	})
}

// outageStays are the tables that grow for as long as a product is used, and why nothing takes their rows away.
var outageStays = map[string]string{
	"tenant_invitations": "a company's list shows whom it invited, also those who never came",
}

// outageKeptForEver has the same people use a product in the same way every day. Once everything has been there for as
// long as it is kept, as much goes as comes, and only what is kept for ever grows.
func outageKeptForEver(t *testing.T) {
	t.Helper()
	const (
		// An account goes thirty days after it is closed, and what is written about that thirty days later.
		steady = 70
		// few is what a table may differ by, as something may go a day earlier or later than the day before.
		few = 10
	)
	w := New(t, raceRoom(), Set("ways.times.audit_kept_days", outageAuditDays))
	acme := w.Company("Acme", w.Person("alice@acme.example"), "acme.example")
	bob := w.Person("bob@acme.example")
	bob.SignUp().Join(acme)
	wiki := acme.Admin().AddApp("Wiki", pb.AppKind_APP_KIND_OIDC, ToEveryone("Reader"))

	for day := range steady {
		outageDayOfUse(acme, wiki, bob, day)
	}
	// The console keeps its own list for longer than these days, so only the product's lines are compared.
	lines := func() int { return w.Database.Kept("audit_events", "project_id = '"+w.Product.ID+"'") }
	before, linesBefore := raceRowsOf(w), lines()
	for day := steady; day < outageDays; day++ {
		outageDayOfUse(acme, wiki, bob, day)
	}
	grew := raceRowsOf(w).grown(before)
	grew["audit_events"] = lines() - linesBefore

	for _, table := range slices.Sorted(maps.Keys(grew)) {
		if _, stays := outageStays[table]; !stays && grew[table] > few {
			t.Errorf("%s grew by %d rows in %d days of the same use, and nothing says why they are kept for ever",
				table, grew[table], outageDays-steady)
		}
	}
	for table, why := range outageStays {
		if grew[table] <= few {
			t.Errorf("%s is said to be kept for ever, as %s, and grew by %d rows", table, why, grew[table])
		}
	}
	raceForgets(w)
	raceNothingBroke(w)
}

// outageDayOfUse is one day of a small company: an owner who changes something and invites somebody who never comes, a
// member who signs in, works in an app and signs out, and a guest who comes, is removed and closes the account.
func outageDayOfUse(acme *Company, wiki *App, bob *Person, day int) {
	w := acme.w
	w.T.Helper()
	w.Pass(Day)
	number := strconv.Itoa(day)

	acme.FounderBack()
	lasts := []int32{30, 31}[day%2]
	office := acme.Admin()
	office.SetRule(func(r *pb.TenantRule) { r.GuestsEndAfterDays = lasts })
	office.Invite("nobody-"+number+"@example.com", guestPlace)

	phone := bob.Device("Phone " + number)
	phone.SignIn(bob.Code(bob.Names[0]))
	phone.Renew()
	phone.Enter(acme)
	phone.Open(wiki)
	phone.SignOut()

	address := "ruth-" + number + "@example.com"
	ruth := w.Person(address)
	laptop := ruth.SignUp()
	w.Pass(codeEvery)
	laptop.Accept(acme.Admin().Invite(address, guestPlace), ruth.Code(address))
	office = acme.Admin()
	Do(w, office.RemoveTenantMember, leavingOf(acme, ruth))
	laptop.Recently()
	Do(w, laptop.DeleteMyAccount, &pb.DeleteMyAccountRequest{Reason: "I was only here for a day"})
}

// outageSummerTime runs the service with a database of a town whose clocks go forward one night. A day is twenty-four
// hours all the same, and what ends after some days ends at that hour and not one earlier or later.
func outageSummerTime(t *testing.T) {
	t.Helper()
	const days = 3
	w := New(t, Host(func(c *identityserver.Config) {
		address, err := url.Parse(c.PostgresDSN)
		if err != nil {
			t.Fatalf("reading the address of the database: %v", err)
		}
		asked := address.Query()
		asked.Set("timezone", "Europe/London")
		address.RawQuery = asked.Encode()
		c.PostgresDSN = address.String()
	}))
	acme := w.Company("Acme", w.Person("alice@acme.example"), "acme.example")

	forward := time.Date(2031, time.March, 30, 1, 0, 0, 0, time.UTC)
	w.Pass(forward.Add(-Day).Sub(w.Clock.Now()))
	acme.FounderBack()
	acme.Admin().SetRule(func(r *pb.TenantRule) { r.GuestsEndAfterDays = days })

	const address = "frank@example.com"
	frank, ivy := w.Person(address), w.Person("ivy@example.com").SignUp()
	phone := frank.SignUp()
	w.Pass(codeEvery)
	place := phone.Accept(acme.Admin().Invite(address, guestPlace), frank.Code(address))
	closing := Do(w, ivy.DeleteMyAccount, &pb.DeleteMyAccountRequest{Reason: "I have no use for it any more"})
	Equal(t, "how long the place of a guest lasts over the change", place.GetEndsAt().AsTime().Sub(w.Clock.Now()), days*Day)
	left := time.UnixMilli(closing.GetDeletionScheduledAtMs()).Sub(w.Clock.Now())
	Equal(t, "how long a closed account can be opened again over the change", left%Day, Span(0))

	w.Pass(days*Day - time.Minute)
	phone.Renew()
	phone.Enter(acme)
	Equal(t, "how often a place was ended a minute before its time", len(guestHeard(w, "member.ended", frank)), 0)
	w.Clock.Pass(time.Minute)
	phone.CannotEnter(acme, refusal.EntryEnded)
	w.Settle()
	Equal(t, "how often it was ended at its time", len(guestHeard(w, "member.ended", frank)), 1)

	stands := "id = '" + ivy.Person.ID + "'"
	w.Pass(left - days*Day - time.Minute)
	Equal(t, "how many accounts there are a minute before one is deleted", w.Database.Kept("users", stands), 1)
	w.Pass(2 * time.Minute)
	Equal(t, "how many there are a minute after", w.Database.Kept("users", stands), 0)
	raceNothingBroke(w)
}

// outageClockAhead runs two services, one with a clock that is a minute ahead of the other's. People are led to the one
// and the other in turn and notice nothing, and what ends does so once.
func outageClockAhead(t *testing.T) {
	t.Helper()
	const (
		ahead  = time.Minute
		people = 12
		rounds = 6
		// Whoever asks for a second code waits a minute by both clocks.
		wait = codeEvery + ahead
	)
	w := New(t, raceRoom(), Set("ways.times.replay_seconds", int64(2*ahead/time.Second)))
	nodes := append(w.running(), raceServer(w, func(o *identityserver.Options) {
		o.Clock = func() time.Time { return w.Clock.Now().Add(ahead) }
	}))
	raceOnly(w, nodes...)
	acme := w.Company("Acme", w.Person("alice@acme.example"), "acme.example")
	wiki := acme.Admin().AddApp("Wiki", pb.AppKind_APP_KIND_OIDC, ToEveryone("Reader"))

	devices := raceSignUps(w, raceNames("bob", "acme.example", people))
	raceJoins(w, acme, devices)
	inside := raceOpens(w, wiki, devices)
	for range rounds {
		w.Pass(90 * time.Second)
		raceRenewals(w, devices)
		for i, visit := range raceEntries(w, acme, devices) {
			claims := w.Product.Reads(visit.Access)
			Equal(t, "the company in a token of somebody who is led to both", claims.Tenant, acme.ID)
			Equal(t, "what the app answers them", appStatus(inside[i]), http.StatusOK)
		}
	}
	shared := &pb.RefreshTokenRequest{RefreshToken: devices[0].Refresh}
	for range len(nodes) * 2 {
		Do(w, devices[0].RefreshToken, shared)
	}

	outageEndsOnBoth(acme, nodes, ahead, wait)
	outageOnce(w)
	raceNothingBroke(w)
}

// outageEndsOnBoth ends the place of a guest on services whose clocks differ. It is there up to that difference before
// its end, and nowhere after it.
func outageEndsOnBoth(acme *Company, nodes []*Node, ahead, wait Span) {
	w := acme.w
	w.T.Helper()
	const address = "frank@example.com"
	acme.Admin().SetRule(func(r *pb.TenantRule) { r.GuestsEndAfterDays = 3 })
	frank := w.Person(address)
	phone := frank.SignUp()
	w.Pass(wait)
	ends := phone.Accept(acme.Admin().Invite(address, guestPlace), frank.Code(address)).GetEndsAt().AsTime()

	onEach := func(does func()) {
		w.T.Helper()
		for _, node := range nodes {
			raceOnly(w, node)
			does()
		}
		raceOnly(w, nodes...)
	}
	w.Pass(ends.Sub(w.Clock.Now()) - ahead - time.Second)
	phone.Renew()
	onEach(func() { phone.Enter(acme) })
	Equal(w.T, "how often a place was ended more than a minute early", len(guestHeard(w, "member.ended", frank)), 0)
	w.Clock.Pass(ahead + time.Second)
	onEach(func() { phone.CannotEnter(acme, refusal.EntryEnded) })
	w.Pass(2 * ahead)
	Equal(w.T, "how often the product hears that it ended", len(guestHeard(w, "member.ended", frank)), 1)
	Equal(w.T, "how many letters the guest gets", guestMailed(w, address, "place_ended"), 1)
}
