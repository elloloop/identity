//go:build e2e

package ways

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/identity"
)

// outageInnards are words of what the service is made of. They are for its log, and no caller is told any of them.
var outageInnards = []string{"database", "postgres", "sql", "pgx", "relation", "pool", "dial", "connection refused", "127.0.0.1", "read-only", "space left"}

// outageAsk is one call that somebody makes while the database has trouble.
type outageAsk struct {
	what string
	// asks makes it, on any goroutine. An answer that says something wrong is an error.
	asks func() *Refusal
	// reads is whether it is answered from what is there, so that it may work where only writing does not.
	reads bool
}

// outageTown is a company with an app, in which everybody is about to do something.
type outageTown struct {
	w    *World
	asks []outageAsk
	// removed are the one whose place ended before the trouble, whose news waits, and the one who is removed during it.
	removed [2]*Person
	reader  *Device
	// kept and told are what the database held and what everybody had heard when the trouble began.
	kept    raceRows
	told    [2]map[string]int
	letters int
}

func newOutageTown(w *World) *outageTown {
	w.T.Helper()
	acme, wiki := raceWithWiki(w)
	gone, bob := attackMember(acme, "gita@acme.example", identity.RoleMember), attackMember(acme, "bob@acme.example", identity.RoleMember)
	dan := attackMember(acme, "dan@acme.example", identity.RoleMember)
	frank, eve := w.Person("frank@example.com"), w.Person("eve@example.com")
	frank.SignUp()
	invited := eve.SignUp()
	w.Pass(time.Minute)
	accepting := &pb.AcceptTenantInvitationRequest{Token: acme.Admin().Invite("eve@example.com").Token, ProofId: invited.Shown(eve.Code("eve@example.com"))}
	phone := frank.Device("Phone")
	typed := phone.Begin(frank.Code("frank@example.com"), pb.ProofUse_PROOF_USE_SIGN_IN).answering(nil)
	dan.Renew()
	inside := dan.Open(wiki)
	admin := acme.Admin()
	grace := w.Person("grace@example.com")

	town := &outageTown{w: w, reader: dan, removed: [2]*Person{gone.Person, bob.Person}}
	town.asks = []outageAsk{
		{what: "asking for a code", asks: func() *Refusal {
			// Each time from another network: one that asks more than a few times a minute is held back for that.
			return raceOneCall(w, grace.Device("Phone").StartProof, outageCodeTo(w.Product, "grace@example.com"))
		}},
		{what: "a code that was typed right", asks: func() *Refusal {
			answer, refused := Try(w, phone.FinishProof, typed)
			if refused == nil && answer.GetSignedIn() == nil {
				w.T.Errorf("a code that was typed right led to %s", ledTo(answer))
			}
			return refused
		}},
		{what: "a renewal", asks: func() *Refusal {
			return raceOneCall(w, dan.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: dan.Refresh})
		}},
		{what: "an entry", asks: func() *Refusal { return raceOneCall(w, dan.RefreshToken, dan.entering(acme)) }},
		{what: "removing a member", asks: func() *Refusal {
			return raceOneCall(w, admin.RemoveTenantMember, leavingOf(acme, bob.Person))
		}},
		{what: "accepting an invitation", asks: func() *Refusal {
			return raceOneCall(w, invited.AcceptTenantInvitation, accepting)
		}},
		{what: "a gate that asks whether somebody is inside", reads: true, asks: func() *Refusal {
			answer, refused := wiki.asksAbout(inside.Session, dan.Network)
			if refused == nil && !answer.GetOpen() {
				w.T.Error("a gate was told that somebody is out who is inside")
			}
			return refused
		}},
		{what: "reading the companies one is in", reads: true, asks: func() *Refusal {
			answer, refused := Try(w, dan.ListMyTenants, &pb.ListMyTenantsRequest{})
			if refused == nil && len(answer.GetTenants()) != 1 {
				w.T.Errorf("somebody in one company was told of %d", len(answer.GetTenants()))
			}
			return refused
		}},
	}
	w.Settle()
	town.told = [2]map[string]int{raceTold(w, gone.Person), raceTold(w, bob.Person)}
	Do(w, admin.RemoveTenantMember, leavingOf(acme, gone.Person)) // Whoever must hear of it has not yet.
	town.kept, town.letters = raceRowsOf(w), w.Post.soFar().taken
	return town
}

// refused makes every call at the same moment. Each is told to try again, within the time a caller waits, and nothing
// of why. None is told yes, and none a no that would put somebody out. Where reading goes on, what only reads may work.
func (o *outageTown) refused(trouble string, reading bool) {
	w := o.w
	w.T.Helper()
	ends := AtOnce(w, len(o.asks), func(i int) outageEnd {
		began := time.Now()
		return outageEnd{refused: o.asks[i].asks(), took: time.Since(began)}
	})
	for i, end := range ends {
		ask := o.asks[i]
		if end.refused == nil {
			if !reading || !ask.reads {
				w.T.Errorf("%s was answered with a yes while the database was %s", ask.what, trouble)
			}
			continue
		}
		outageTellsNothing(w, ask.what+" while the database was "+trouble, end)
	}
	Equal(w.T, "how many letters went of what could not be kept", w.Post.soFar().taken-o.letters, 0)
}

// outageTellsNothing checks that a call which the database's trouble ended says to try again, and nothing else.
func outageTellsNothing(w *World, what string, end outageEnd) {
	w.T.Helper()
	if end.refused.Code != connect.CodeUnavailable {
		w.T.Errorf("%s came to %s, and must be told to try again: %v", what, raceWords(end.refused), connect.CodeUnavailable)
	}
	said := strings.ToLower(end.refused.Says + " " + inWords(end.refused.Detail))
	for _, word := range outageInnards {
		if strings.Contains(said, word) {
			w.T.Errorf("%s is told of %q, which is the service's own: %s", what, word, said)
		}
	}
	if end.took > outageAnswers {
		w.T.Errorf("%s was answered after %s, and nobody may wait longer than %s", what, end.took, outageAnswers)
	}
}

// goesOn is called when the trouble is over. What was there is there and nothing else is, the same calls work with what
// they were sent before, and everything is told once.
func (o *outageTown) goesOn(trouble string) {
	w := o.w
	w.T.Helper()
	began := time.Now()
	raceWake(w, o.reader)
	if took := time.Since(began); took > outageAnswers {
		w.T.Errorf("the service went on %s after the database was no longer %s", took, trouble)
	}
	Equal(w.T, "what changed in the tables while the database was "+trouble, raceRowsOf(w).since(o.kept), map[string]string{})
	for _, ask := range o.asks {
		if refused := ask.asks(); refused != nil {
			w.T.Errorf("%s came to %s once the database was no longer %s", ask.what, raceWords(refused), trouble)
		}
	}
	w.Settle()
	w.Pass(time.Hour)
	for i, who := range o.removed {
		heard := raceMore(raceTold(w, who), o.told[i])
		for _, news := range []string{"event member.removed", "letter place_ended"} {
			Equal(w.T, "how often it was told that the place of "+who.Names[0]+" ended, by "+news, heard[news], 1)
		}
	}
	outageOnce(w)
}

// outageOnce checks that no letter and no event went twice in this World.
func outageOnce(w *World) {
	w.T.Helper()
	sent := map[string]int{}
	for _, letter := range w.Post.To("") {
		sent[letter.ID]++
	}
	for id, times := range sent {
		if times != 1 {
			w.T.Errorf("the letter %s went %d times", id, times)
		}
	}
	w.Events.mu.Lock()
	defer w.Events.mu.Unlock()
	Equal(w.T, "how many events came again", w.Events.twice, 0)
}

// outageGone has the database gone for ten seconds, in which everybody tries again and again.
func outageGone(t *testing.T) {
	t.Helper()
	const lasts, again = 10 * time.Second, 500 * time.Millisecond
	w := New(t, OwnDatabase(), Servers(2))
	town := newOutageTown(w)
	w.Database.Stop()
	tries := time.NewTicker(again)
	defer tries.Stop()
	for began := time.Now(); time.Since(began) < lasts; <-tries.C {
		town.refused("gone", false)
	}
	for _, n := range w.running() {
		if err := outageWork(w, n); err == nil {
			t.Error("a service that reached no database says that nothing is left to do")
		}
	}
	w.Database.Start()
	town.goesOn("gone")
}

// outageRuns runs statements on a World's database, which may be one that takes no writes.
func outageRuns(w *World, statements ...string) {
	w.T.Helper()
	w.Database.ask(func(ctx context.Context, conn *pgx.Conn) error {
		for _, statement := range append([]string{"SET default_transaction_read_only = off"}, statements...) {
			if _, err := conn.Exec(ctx, statement); err != nil {
				return fmt.Errorf("%s: %w", statement, err)
			}
		}
		return nil
	})
}

// outageEndsConnections ends that many of the connections the service holds, as a database does that moves elsewhere.
func outageEndsConnections(w *World, most int) int {
	w.T.Helper()
	ended := 0
	w.Database.ask(func(ctx context.Context, conn *pgx.Conn) error {
		const ends = `SELECT count(pg_terminate_backend(pid)) FROM (
			SELECT pid FROM pg_stat_activity
			WHERE datname = current_database() AND pid <> pg_backend_pid() AND backend_type = 'client backend' LIMIT $1) held`
		if err := conn.QueryRow(ctx, ends, most).Scan(&ended); err != nil {
			return fmt.Errorf("ending connections: %w", err)
		}
		return nil
	})
	return ended
}

// outageReadOnly has the database take no writes for a while, as one does that was just made the main one or is not yet.
func outageReadOnly(t *testing.T) {
	t.Helper()
	const every = 100 // More than the service holds.
	w := New(t)
	town := newOutageTown(w)
	name := ""
	w.Database.ask(func(ctx context.Context, conn *pgx.Conn) error {
		return conn.QueryRow(ctx, "SELECT quote_ident(current_database())").Scan(&name)
	})
	outageRuns(w, "ALTER DATABASE "+name+" SET default_transaction_read_only = on")
	outageEndsConnections(w, every)
	for range outageRounds {
		town.refused("read-only", true)
	}
	outageRuns(w, "ALTER DATABASE "+name+" RESET default_transaction_read_only")
	outageEndsConnections(w, every)
	town.goesOn("read-only")
}

// outageFull has the database refuse every row for want of room.
func outageFull(t *testing.T) {
	t.Helper()
	w := New(t)
	town := newOutageTown(w)
	w.Database.ask(func(ctx context.Context, conn *pgx.Conn) error {
		const full = `CREATE FUNCTION outage_full() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN RAISE EXCEPTION 'could not extend file: No space left on device' USING ERRCODE = 'disk_full'; END $$`
		if _, err := conn.Exec(ctx, full); err != nil {
			return err
		}
		all, err := tables(ctx, conn)
		if err != nil {
			return err
		}
		for _, table := range all {
			trigger := "CREATE TRIGGER outage_full BEFORE INSERT OR UPDATE ON " + table.name + " FOR EACH ROW EXECUTE FUNCTION outage_full()"
			if _, err := conn.Exec(ctx, trigger); err != nil {
				return fmt.Errorf("filling %s: %w", table.name, err)
			}
		}
		return nil
	})
	for range outageRounds {
		town.refused("full", true)
	}
	outageRuns(w, "DROP FUNCTION outage_full() CASCADE")
	town.goesOn("full")
}

// outageOneCut ends one of the service's connections at a time. At most the one call that is given it fails.
func outageOneCut(t *testing.T) {
	t.Helper()
	const rounds, calls = 5, 15
	w := New(t)
	acme := raceAcme(w)
	bob := raceBob(acme)
	bob.Renew()
	raceEntries(w, acme, []*Device{bob, acme.Founder}) // The service holds more than one connection.
	ended, failed := 0, 0
	for range rounds {
		ended += outageEndsConnections(w, 1)
		for range calls {
			// The service takes the connection first that it used last, so it takes two at once to come to the one that was cut.
			for _, end := range AtOnce(w, 2, func(int) outageEnd { return outageAsks(w, bob.RefreshToken, bob.entering(acme)) }) {
				if end.refused != nil {
					failed++
					outageTellsNothing(w, "an entry whose connection was cut", end)
				}
			}
		}
		if failed > ended {
			t.Fatalf("%d entries failed after %d connections were cut", failed, ended)
		}
	}
	bob.Renew()
	bob.Works()
}

// outageBefore starts a service while its database is not there yet. It says so and does not pretend to serve, and one
// that is started again when the database is there does.
func outageBefore(t *testing.T) {
	t.Helper()
	w := New(t, OwnDatabase())
	acme := raceAcme(w)
	w.Database.Stop()
	began := time.Now()
	if _, err := identityserver.New(t.Context(), w.options()); err == nil {
		t.Fatal("a service that reaches no database says that it can serve")
	}
	if took := time.Since(began); took > outageAnswers {
		t.Errorf("a service took %s to find that there is no database, and may take %s", took, outageAnswers)
	}
	w.Database.Start()
	raceOnly(w, w.start())
	outageGoesOn(w, acme)
}

// outageAnswersLost cuts the service off after each commit of a renewal, so that the answer is lost and the token is
// used. The device sends it again and goes on.
func outageAnswersLost(t *testing.T) {
	t.Helper()
	const most = 20 // Far more commits than one renewal has.
	cut := newRaceCut(t)
	w := New(t, Host(cut.between))
	d := w.Person("alice@example.com").SignUp()
	lost := 0
	for commit := 1; ; commit++ {
		if commit > most {
			t.Fatalf("one renewal has more than %d commits", most)
		}
		cut.arm(0, commit)
		end := outageAsks(w, d.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: d.Refresh})
		if !cut.mend() {
			if end.refused != nil {
				t.Errorf("a renewal that was not cut off came to %s", raceWords(end.refused))
			}
			break
		}
		lost++
		if end.refused != nil { // What comes after the answer is decided may be cut off and the answer still arrive.
			outageTellsNothing(w, "a renewal whose answer was lost", end)
		}
		raceWake(w, d)
		d.Renew()
		d.Works()
	}
	if lost == 0 {
		t.Error("no renewal lost its answer, so nothing was shown")
	}
}

// outageInFlight takes the database away while twenty devices renew over and over. Nobody is signed out for an answer
// that was lost: each goes on with the last token it was given.
func outageInFlight(t *testing.T) {
	t.Helper()
	const people, again = 20, 20 * time.Millisecond
	w := New(t, OwnDatabase(), Servers(2))
	devices := raceSignUps(w, raceNames("reader", "example.com", people))
	onlooker := w.Person("alice@example.com").Device("Phone")
	over, ended := make(chan struct{}), make(chan [2]int, people)
	for _, d := range devices {
		go func() { ended <- outageRenews(d, again, over) }()
	}
	w.Database.Stop()
	w.Database.Start()
	raceWake(w, onlooker)
	close(over)
	renewed, failed := 0, 0
	for range devices {
		one := outageNext(w, "the end of somebody's renewals", ended)
		renewed, failed = renewed+one[0], failed+one[1]
	}
	t.Logf("%d renewals worked and %d did not while the database was taken away and came back", renewed, failed)
	raceRenewals(w, devices)
	for _, d := range devices {
		d.Works()
	}
	raceForgets(w)
}

// outageRenews renews on one device until it is over, and returns how many renewals worked and how many did not. One
// that did not may only say to try again. It runs on a goroutine of its own.
func outageRenews(d *Device, again time.Duration, over <-chan struct{}) (counts [2]int) {
	tries := time.NewTicker(again)
	defer tries.Stop()
	for {
		answer, refused := Try(d.w, d.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: d.Refresh})
		switch {
		case refused == nil:
			counts[0]++
			d.Access, d.Refresh = answer.GetAccessToken(), answer.GetRefreshToken()
		case refused.Code == connect.CodeUnavailable:
			counts[1]++
		default:
			d.w.T.Errorf("a renewal while something was away came to %s", raceWords(refused))
			return counts
		}
		select {
		case <-over:
			return counts
		case <-tries.C:
		}
	}
}
