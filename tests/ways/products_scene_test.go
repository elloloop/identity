//go:build e2e

package ways

import (
	"bytes"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
)

// productsMoment passes between two steps of a story, so no two of them happened at one time and a list can tell which
// came first.
const productsMoment = time.Second

// productsGoes tells a story step by step, with a moment and whatever else is wanted between every two of them.
func productsGoes(w *World, between func(), steps ...func()) {
	w.T.Helper()
	for _, step := range steps {
		step()
		w.Pass(productsMoment)
		between()
	}
}

// productsCalls is where the calls of the contract are served.
const productsCalls = "/identity.v1.IdentityService/"

// productsTwice has every service of a World carry out each call that changes something twice, as it does for an app
// whose answer was lost on the way. The caller gets the first answer. The second call may be refused, as it is another
// call to the service, but it may not break anything.
//
// RefreshToken is carried out once. A token that comes a second time ends the session, as it may have been stolen.
func productsTwice(w *World) {
	w.T.Helper()
	for _, node := range w.running() {
		served := node.http.Config.Handler
		node.http.Config.Handler = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			call, isCall := strings.CutPrefix(r.URL.Path, productsCalls)
			if !isCall || call == "RefreshToken" || slices.Contains(raceReads, call) {
				served.ServeHTTP(rw, r)
				return
			}
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(rw, "the call could not be read", http.StatusBadRequest)
				return
			}
			first := productsServed(served, r, body)
			again := r.Clone(r.Context())
			trace := randomHex(16)
			again.Header.Set("X-Request-Id", trace)
			again.Header.Set("Traceparent", "00-"+trace+"-"+randomHex(8)+"-01")
			if second := productsServed(served, again, body); second.Code >= http.StatusInternalServerError {
				w.T.Errorf("%s was sent a second time, and that broke it: status %d", call, second.Code)
			}
			maps.Copy(rw.Header(), first.Header())
			rw.WriteHeader(first.Code)
			_, _ = rw.Write(first.Body.Bytes()) // Who hung up needs no answer.
		})
	}
}

// productsServed has a call carried out, and keeps the answer.
func productsServed(by http.Handler, r *http.Request, body []byte) *httptest.ResponseRecorder {
	sent := r.Clone(r.Context())
	sent.Body = io.NopCloser(bytes.NewReader(body))
	answer := httptest.NewRecorder()
	by.ServeHTTP(answer, sent)
	return answer
}

// productsLine is a line of a company's audit list: what happened, and who did it or whom it was done to.
type productsLine struct {
	kind string
	who  *Person
}

// is says whether a line of the list tells this.
func (l productsLine) is(line *pb.TenantAuditEvent) bool {
	return line.GetType() == l.kind && (line.GetActorUserId() == l.who.ID || line.GetTargetUserId() == l.who.ID)
}

// productsTells checks that a company's audit list tells a story in the order it happened. Other lines may stand
// between, and what happened at one moment has no order. It returns the whole list, the oldest line first.
func productsTells(admin *Visit, story ...productsLine) []*pb.TenantAuditEvent {
	admin.w.T.Helper()
	lines := doorsListed(admin, &pb.ListTenantAuditEventsRequest{TenantId: admin.Company.ID})
	slices.Reverse(lines)
	rest, since := slices.Clone(lines), time.Time{}
	for _, told := range story {
		at := slices.IndexFunc(rest, func(line *pb.TenantAuditEvent) bool {
			return told.is(line) && !line.GetAt().AsTime().Before(since)
		})
		if at < 0 {
			admin.w.T.Fatalf("the audit list of %s does not tell in its place that there was a %s of %v. It says: %s",
				admin.Company.Name, told.kind, told.who.Names, inWords(lines))
		}
		since = rest[at].GetAt().AsTime()
		rest = slices.Delete(rest, at, at+1)
	}
	return lines
}

// productsSilent checks that something a company is shown names nothing of what it must not know.
func productsSilent(t testing.TB, what string, shown any, hidden ...string) {
	t.Helper()
	said := inWords(shown)
	for _, name := range hidden {
		if name == "" {
			t.Fatalf("%s is looked through for something that has no name", what)
		}
		if strings.Contains(said, name) {
			t.Errorf("%s tells of %s: %s", what, name, said)
		}
	}
}

// productsServes checks that a token opens the data of one company at the product's services, and of none of the rest.
func productsServes(at *Visit, others ...*Company) {
	at.w.T.Helper()
	product := at.Company.product
	Equal(at.w.T, "whether a token for "+at.Company.Name+" opens it", product.WouldServe(at.Access, at.Company.ID), true)
	for _, other := range others {
		Equal(at.w.T, "whether a token for "+at.Company.Name+" opens "+other.Name, product.WouldServe(at.Access, other.ID), false)
	}
}

// productsMembersMayAdd is the rule of a company whose members may bring non-human identities of their own.
func productsMembersMayAdd(r *pb.TenantRule) {
	r.NonHuman = &pb.NonHumanRule{
		MayAdd: pb.NonHumanAdd_NON_HUMAN_ADD_MEMBERS, MaxKeyAgeSeconds: int64((90 * Day).Seconds()),
	}
}
