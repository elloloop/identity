//go:build e2e

package ways

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/identityserver"
)

// raceCut stands between the first service of a World and its database, and cuts the two off from each other where a
// test says: before a statement, or after a commit whose answer is still on its way. It is what a machine that stops
// and a network that goes look like from both sides. Everything open ends there, and nobody gets through until mend.
//
//	cut := newRaceCut(t)
//	w := New(t, Servers(2), Host(cut.between))
type raceCut struct {
	t        testing.TB
	listener net.Listener

	mu     sync.Mutex
	behind string
	open   map[net.Conn]bool
	apart  bool
	// statements and commits count what the service sent since it was last armed. A statement that only reads is counted
	// where it follows a commit, and nowhere else: a cut before it leaves what a cut before the next one leaves. What
	// the service does outside its database, such as sending a mail, comes after a commit and before that first one.
	statements int
	commits    int
	// wrote is what the commit it is cut off after writes for good.
	wrote string
	kept  bool // The last statement was a commit.
	// statement is the one that is not let through, and commit the one whose answer is not. Zero is none.
	statement int
	commit    int
	happened  bool
}

// raceTalk is what a service said on one connection: the text of each statement it prepared, by its name, and the name
// of the one it runs next.
type raceTalk struct {
	texts map[string]string
	next  string
}

// hears takes one message, and returns the text of the statement it runs, if it runs one: a text of its own, or one
// that was prepared.
func (t *raceTalk) hears(message []byte) (text string, runs bool) {
	word := func(from []byte) (string, []byte) {
		first, rest, _ := bytes.Cut(from, []byte{0})
		return string(first), rest
	}
	body := message[5:]
	switch message[0] {
	case 'Q':
		text, _ = word(body)
		return text, true
	case 'P':
		name, rest := word(body)
		t.texts[name], _ = word(rest)
	case 'B':
		_, rest := word(body)
		t.next, _ = word(rest)
	case 'E':
		return t.texts[t.next], true
	}
	return "", false
}

// raceWrites says whether a statement may change what is kept. One that waits for a row counts as one that does.
func raceWrites(text string) bool {
	words := strings.FieldsFunc(strings.ToLower(text), func(r rune) bool { return r != '_' && (r < 'a' || r > 'z') })
	if len(words) == 0 {
		return true
	}
	switch words[0] {
	case "begin", "rollback":
		return false
	case "select", "with":
		return slices.ContainsFunc(words, func(word string) bool {
			return slices.Contains([]string{"insert", "update", "delete", "merge"}, word)
		})
	default:
		return true
	}
}

// raceLocks is how a statement that only reads says that others have to wait for it.
var raceLocks = regexp.MustCompile(`(?i)\bfor (no key )?update\b`)

func newRaceCut(t testing.TB) *raceCut {
	t.Helper()
	var config net.ListenConfig
	listener, err := config.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("opening a port: %v", err)
	}
	c := &raceCut{t: t, listener: listener, open: map[net.Conn]bool{}}
	t.Cleanup(func() {
		_ = listener.Close()
		c.part()
	})
	go c.take()
	return c
}

// between puts the cut in front of the first service that is started. The others reach the database themselves.
func (c *raceCut) between(settings *identityserver.Config) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.behind != "" {
		return
	}
	server, err := pgx.ParseConfig(settings.PostgresDSN)
	if err != nil {
		c.t.Fatalf("reading the address of the database: %v", err)
	}
	address, err := url.Parse(settings.PostgresDSN)
	if err != nil {
		c.t.Fatalf("reading the address of the database: %v", err)
	}
	c.behind = net.JoinHostPort(server.Host, strconv.Itoa(int(server.Port)))
	address.Host = c.listener.Addr().String()
	asked := address.Query()
	asked.Set("sslmode", "disable") // What goes by is read here.
	address.RawQuery = asked.Encode()
	settings.PostgresDSN = address.String()
}

// arm cuts before that statement, counted from now on, and after that commit, before the service hears that it was
// kept. Zero is never.
func (c *raceCut) arm(statement, commit int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.statements, c.commits, c.kept, c.happened, c.wrote = 0, 0, false, false, ""
	c.statement, c.commit = statement, commit
}

// mend lets the service through again, and says whether it was cut off since it was armed.
func (c *raceCut) mend() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.apart, c.statement, c.commit = false, 0, 0
	return c.happened
}

// written is what the commit it was cut off after wrote for good.
func (c *raceCut) written() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wrote
}

// part ends every connection and lets nobody through.
func (c *raceCut) part() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.apart, c.happened = true, true
	for conn := range c.open {
		_ = conn.Close()
	}
	clear(c.open)
}

func (c *raceCut) take() {
	for {
		service, err := c.listener.Accept()
		if err != nil {
			return // The test is over.
		}
		go c.lead(service)
	}
}

// lead joins the service with its database until one of them leaves or they are cut off.
func (c *raceCut) lead(service net.Conn) {
	defer func() { _ = service.Close() }()
	c.mu.Lock()
	behind, apart := c.behind, c.apart
	c.mu.Unlock()
	if apart {
		return
	}
	database, err := net.DialTimeout("tcp", behind, time.Second)
	if err != nil {
		return // The service learns by the end of its connection that the database is not there.
	}
	defer func() { _ = database.Close() }()
	if !c.joins(service, database) {
		return
	}
	defer c.leaves(service, database)

	var kept atomic.Bool
	left := make(chan struct{}, 2)
	go func() {
		c.statementsOf(service, database, &kept)
		left <- struct{}{}
	}()
	go func() {
		c.answersOf(database, service, &kept)
		left <- struct{}{}
	}()
	<-left
}

func (c *raceCut) joins(ends ...net.Conn) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.apart {
		return false
	}
	for _, end := range ends {
		c.open[end] = true
	}
	return true
}

func (c *raceCut) leaves(ends ...net.Conn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, end := range ends {
		delete(c.open, end)
	}
}

// statementsOf passes on what the service sends, one message after the other, up to the one it is cut off before.
func (c *raceCut) statementsOf(service io.Reader, database io.Writer, kept *atomic.Bool) {
	from := bufio.NewReader(service)
	talk := raceTalk{texts: map[string]string{}}
	for first := true; ; first = false {
		message, err := raceMessage(from, first)
		if err != nil {
			return
		}
		if !first {
			if text, runs := talk.hears(message); runs && !c.lets(text, kept) {
				return
			}
		}
		if _, err := database.Write(message); err != nil {
			return
		}
	}
}

// raceMessage reads one message of the protocol Postgres speaks: a letter for its kind, its length, and what it says.
// The first one of a connection has no letter.
func raceMessage(from *bufio.Reader, first bool) ([]byte, error) {
	head := make([]byte, 5)
	if first {
		head = head[1:]
	}
	if _, err := io.ReadFull(from, head); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(head[len(head)-4:])
	if length < 4 {
		return nil, fmt.Errorf("a message of %d bytes is none", length)
	}
	message := make([]byte, len(head)+int(length)-4)
	copy(message, head)
	_, err := io.ReadFull(from, message[len(head):])
	return message, err
}

// lets counts one statement that is run, and says whether it goes through.
func (c *raceCut) lets(text string, kept *atomic.Bool) bool {
	commits := strings.EqualFold(strings.Trim(text, " ;"), "commit")
	c.mu.Lock()
	counts := c.kept || raceWrites(text)
	c.kept = commits
	if !commits && raceWrites(raceLocks.ReplaceAllString(text, "")) && c.commits+1 == c.commit {
		c.wrote += strings.Join(strings.Fields(text), " ") + "\n"
	}
	if counts {
		c.statements++
	}
	if commits {
		c.commits++
		if c.commits == c.commit {
			kept.Store(true)
		}
	}
	cut := counts && c.statements == c.statement
	c.mu.Unlock()
	if cut {
		c.part()
	}
	return !cut
}

// answersOf passes on what the database answers, up to the answer to the commit it is cut off after. The service sends
// nothing more before it has that answer, so what comes next once the commit went by is the answer to it.
func (c *raceCut) answersOf(database io.Reader, service io.Writer, kept *atomic.Bool) {
	chunk := make([]byte, 32*1024)
	for {
		n, err := database.Read(chunk)
		if err != nil {
			return
		}
		if kept.Load() {
			c.part()
			return
		}
		if _, err := service.Write(chunk[:n]); err != nil {
			return
		}
	}
}

// raceWake calls until a service that lost its connections has new ones. A connection that broke while nobody used it
// is found out by the call that is given it, and that call fails.
func raceWake(w *World, d *Device) {
	w.T.Helper()
	const connections = 10
	for range connections {
		failed := 0
		for _, refused := range AtOnce(w, connections, func(int) *Refusal {
			_, refused := Try(w, d.GetLook, &pb.GetLookRequest{Product: d.Person.product.ID})
			return refused
		}) {
			if refused != nil {
				failed++
			}
		}
		if failed == 0 {
			return
		}
	}
	w.T.Fatalf("the service still fails calls after %d times %d of them since its database is back", connections, connections)
}

// raceRows is what every table holds: how many rows, and a digest of them. When something was last used is left out, as
// reading may write that. So are the audit lines that say nothing was done: those of calls that were refused, and the
// one an operator's call gets before it runs.
type raceRows map[string]raceTable

type raceTable struct {
	rows   int
	digest string
	// lines are how many audit lines there are of each kind. Other tables have none.
	lines map[string]int
}

// raceDone is what an audit line says of something that was done. A line may say that somebody asked for what was so
// already, or that the answer of before was given again: that was seen, and nothing was done.
const raceDone = " WHERE success AND event_type NOT IN ('refused', 'call_refused', 'operator_call')" +
	" AND coalesce(details->>'unchanged', details->>'replayed', '') <> 'true'"

func raceRowsOf(w *World) raceRows {
	w.T.Helper()
	found := raceRows{}
	w.Database.ask(func(ctx context.Context, conn *pgx.Conn) error {
		all, err := tables(ctx, conn)
		if err != nil {
			return err
		}
		selects := make([]string, len(all))
		for i, table := range all {
			var reads []string
			for n, column := range table.columns {
				if !strings.HasPrefix(column, "last_") {
					reads = append(reads, table.reads[n])
				}
			}
			row := "md5(ROW(" + strings.Join(reads, ", ") + ")::text)"
			selects[i] = "SELECT '" + table.name + "', count(*), coalesce(md5(string_agg(" + row + ", '' ORDER BY " + row +
				")), '') FROM " + table.name
			if table.name == "audit_events" {
				selects[i] += raceDone
			}
		}
		rows, err := conn.Query(ctx, strings.Join(selects, " UNION ALL "))
		if err != nil {
			return fmt.Errorf("read the tables: %w", err)
		}
		var (
			name string
			one  raceTable
		)
		_, err = pgx.ForEachRow(rows, []any{&name, &one.rows, &one.digest}, func() error {
			found[name] = one
			return nil
		})
		if err != nil {
			return err
		}
		lines := found["audit_events"]
		lines.lines = map[string]int{}
		var many int
		rows, err = conn.Query(ctx, "SELECT event_type, count(*) FROM audit_events"+raceDone+" GROUP BY event_type")
		if err != nil {
			return fmt.Errorf("count the audit lines: %w", err)
		}
		_, err = pgx.ForEachRow(rows, []any{&name, &many}, func() error {
			lines.lines[name] = many
			return nil
		})
		found["audit_events"] = lines
		return err
	})
	return found
}

// since says what changed in each table since before: how many rows more, or fewer, or that some have another content.
// Tables that are as they were are not in it.
func (r raceRows) since(before raceRows) map[string]string {
	changed := map[string]string{}
	for name, now := range r {
		was := before[name]
		switch {
		case now.rows != was.rows:
			changed[name] = strconv.Itoa(now.rows-was.rows) + " rows"
			for _, kind := range slices.Sorted(maps.Keys(now.lines)) {
				if n := now.lines[kind]; n != was.lines[kind] {
					changed[name] += ", " + strconv.Itoa(n-was.lines[kind]) + " " + kind
				}
			}
		case now.digest != was.digest:
			changed[name] = "other values"
		}
	}
	return changed
}

// grown says by how many rows each table grew since before. A table that has as many as before is not in it.
func (r raceRows) grown(before raceRows) map[string]int {
	more := map[string]int{}
	for name, now := range r {
		if n := now.rows - before[name].rows; n != 0 {
			more[name] = n
		}
	}
	return more
}

// raceToldAll is what became known at all: how many events of each kind were delivered, and how many letters of each
// kind were sent.
func raceToldAll(w *World) map[string]int {
	w.T.Helper()
	told := map[string]int{}
	for _, event := range w.Events.Heard("") {
		told["event "+event.Type]++
	}
	for _, letter := range w.Post.To("") {
		told["letter "+letter.Kind]++
	}
	return told
}

// raceTold is what became known of some people: how many events of each kind named them, and how many letters of each
// kind they got.
func raceTold(w *World, people ...*Person) map[string]int {
	w.T.Helper()
	told := map[string]int{}
	for _, event := range w.Events.Heard("") {
		about := slices.ContainsFunc(people, func(p *Person) bool {
			return p.ID != "" && event.UserID == p.ID || slices.Contains(p.Names, event.Address)
		})
		if about {
			told["event "+event.Type]++
		}
	}
	for _, person := range people {
		for _, name := range person.Names {
			for _, letter := range w.Post.To(name) {
				told["letter "+letter.Kind]++
			}
		}
	}
	return told
}

// raceMore is what is in now and was not in before.
func raceMore(now, before map[string]int) map[string]int {
	more := maps.Clone(now)
	for what, n := range before {
		more[what] -= n
	}
	maps.DeleteFunc(more, func(_ string, n int) bool { return n == 0 })
	return more
}

// TestWhatACutCounts has a service say on one connection what it says to change something, and asks what of it is a
// place to be cut off at.
func TestWhatACutCounts(t *testing.T) {
	message := func(kind byte, words ...string) []byte {
		body := []byte(strings.Join(words, "\x00") + "\x00")
		return append(binary.BigEndian.AppendUint32([]byte{kind}, uint32(len(body)+4)), body...)
	}
	runs := func(name string) [][]byte { return [][]byte{message('B', "", name), message('E', "")} }
	c := &raceCut{t: t, open: map[net.Conn]bool{}}
	talk := raceTalk{texts: map[string]string{}}
	var kept atomic.Bool
	said := []struct {
		messages [][]byte
		counts   bool
	}{
		{[][]byte{message('P', "s1", "SELECT id FROM users WHERE id = $1"), message('P', "s2", "UPDATE users SET name = $1")}, false},
		{[][]byte{message('Q', "begin")}, false},
		{runs("s1"), false},
		{runs("s2"), true},
		{[][]byte{message('Q', "commit")}, true},
		{runs("s1"), true}, // It is the first after a commit.
		{runs("s1"), false},
		{[][]byte{message('P', "", "WITH gone AS (DELETE FROM users RETURNING id) SELECT id FROM gone"), message('B', "", ""), message('E', "")}, true},
		{[][]byte{message('P', "", "SELECT id FROM users FOR UPDATE"), message('B', "", ""), message('E', "")}, true},
		{[][]byte{message('Q', "rollback")}, false},
	}
	for i, one := range said {
		before := c.statements
		for _, m := range one.messages {
			if text, isRun := talk.hears(m); isRun && !c.lets(text, &kept) {
				t.Errorf("%d. does not go through, and nothing is to be cut", i)
			}
		}
		if counts := c.statements != before; counts != one.counts {
			t.Errorf("%d. is counted: %v, and has to be: %v", i, counts, one.counts)
		}
	}
	if c.commits != 1 {
		t.Errorf("%d commits were counted, and there was one", c.commits)
	}
	c.arm(2, 0)
	first, second := c.lets("DELETE FROM users", &kept), c.lets("DELETE FROM users", &kept)
	if !first || second || !c.mend() {
		t.Errorf("armed for the second statement, the first goes through: %v, and the second: %v", first, second)
	}
}
