//go:build e2e

package ways

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/refusal"
)

// attackFirst is the one call that the server's own secret opens.
const attackFirst = "CreateFirstPlatformAdmin"

// attackHost is the host itself. Its first staff admin is there, so its secret has done all it is for.
type attackHost struct {
	w     *World
	meter *attackMeter
	// calls are those of the host's staff, but for the one that makes the first of them.
	calls []string
	names attackNames
}

func newAttackHost(w *World) *attackHost {
	w.T.Helper()
	w.Staffed()
	calls := slices.DeleteFunc(attackCalls(w.T, identity.AskOperator), func(call string) bool { return call == attackFirst })
	return &attackHost{
		w: w, meter: attackMetered(w), calls: calls,
		names: attackNobodys().with(attackNames{"project_id": w.Product.ID, "user_id": w.hosting().admin.Person.ID}),
	}
}

// admin is the first of the host's staff, and the only person among them.
func (s *attackHost) admin() *Device { return s.w.hosting().admin }

// makes makes a first platform admin with this secret, or tries to. An empty one is not sent. Each try comes from a
// network of its own, as one network may try a few times a minute only.
func (s *attackHost) makes(secret, email string) (*pb.CreateFirstPlatformAdminResponse, *Refusal) {
	s.w.T.Helper()
	headers := http.Header{"X-Forwarded-For": {s.w.newNetwork()}}
	if secret != "" {
		headers.Set(middleware.AdminAPISecretHeader, secret)
	}
	calls := s.w.client(strings.TrimPrefix(issuerURL, "https://"), headers)
	made, refused := Try(s.w, calls.CreateFirstPlatformAdmin, &pb.CreateFirstPlatformAdminRequest{Email: email})
	if refused == nil {
		s.w.secret("the password of a first admin", made.GetGeneratedPassword())
	}
	return made, refused
}

// makesNone fails where a first platform admin was made, or where it was refused for another reason.
func (s *attackHost) makesNone(what, secret, email string, code connect.Code, reason refusal.Reason) {
	s.w.T.Helper()
	if _, refused := s.makes(secret, email); !raceIs(refused, code, reason) {
		s.w.T.Errorf("%s came to %s, and must be refused with %v (%s)", what, raceWords(refused), code, reason)
	}
}

// onItsFirstDay runs two services of this host on a database in which nobody is anything yet.
func (s *attackHost) onItsFirstDay(day func(empty *Database)) {
	s.w.T.Helper()
	empty := newDatabase(s.w.T, false)
	onto := func(o *identityserver.Options) { o.Config.PostgresDSN = empty.DSN }
	first := []*Node{raceServer(s.w, onto), raceServer(s.w, onto)}
	now := s.w.running()
	raceOnly(s.w, first...)
	defer raceOnly(s.w, now...)
	day(empty)
}

// first makes the first platform admin of a host. It takes the secret, and it works once.
func (s *attackHost) first() {
	s.w.T.Helper()
	s.onItsFirstDay(func(empty *Database) {
		s.w.T.Helper()
		const address = "first@staff.example"
		s.makesNone("a first admin without the secret", "", address, connect.CodePermissionDenied, refusal.OperatorSecretWrong)
		s.makesNone("a first admin with another secret", randomHex(32), address,
			connect.CodePermissionDenied, refusal.OperatorSecretWrong)
		Equal(s.w.T, "how many platform admins there are before the first", empty.Kept("platform_admin_grants", ""), 0)

		made, refused := s.makes(adminSecret, address)
		if refused != nil {
			s.w.T.Fatalf("the secret of an empty host made no first admin: %s", raceWords(refused))
		}
		s.makesNone("a second one with the same address", adminSecret, address, connect.CodeAlreadyExists, refusal.FirstAdminHeld)
		s.makesNone("a second one", adminSecret, "second@staff.example", connect.CodeFailedPrecondition, refusal.FirstAdminExists)
		Equal(s.w.T, "how many platform admins there are", empty.Kept("platform_admin_grants", ""), 1)
		Equal(s.w.T, "whether the one who was made is the one there is",
			empty.Kept("platform_admin_grants", "user_id = '"+made.GetAdminId()+"'"), 1)
		Equal(s.w.T, "how many accounts there are", empty.Kept("users", ""), 1)
	})
}

// twoAtOnce makes two first platform admins at the same moment, on two services of one host. One of them is made, and
// nothing is left of the other.
func (s *attackHost) twoAtOnce() {
	s.w.T.Helper()
	s.onItsFirstDay(func(empty *Database) {
		s.w.T.Helper()
		addresses := []string{"first@staff.example", "second@staff.example"}
		ends := AtOnce(s.w, len(addresses), func(i int) *Refusal {
			_, refused := s.makes(adminSecret, addresses[i])
			return refused
		})
		made := 0
		for _, refused := range ends {
			switch {
			case refused == nil:
				made++
			case !raceIs(refused, connect.CodeFailedPrecondition, refusal.FirstAdminExists):
				s.w.T.Errorf("the later of two first admins came to %s", raceWords(refused))
			}
		}
		Equal(s.w.T, "how many of two first admins were made", made, 1)
		Equal(s.w.T, "how many platform admins there are after two were made at once", empty.Kept("platform_admin_grants", ""), 1)
		Equal(s.w.T, "how many accounts there are after two were made at once", empty.Kept("users", ""), 1)
	})
}

// bySecret makes each call of the host's staff with the secret: alone, and beside the token of an admin of a product.
// It opens none of them, and each try is a line and a number that somebody watches.
func (s *attackHost) bySecret() {
	s.w.T.Helper()
	s.makesNone("another first admin", adminSecret, "second@staff.example", connect.CodeFailedPrecondition, refusal.FirstAdminExists)
	s.makesNone("the first admin once more", adminSecret, s.admin().Person.Names[0],
		connect.CodeAlreadyExists, refusal.FirstAdminHeld)

	secret := oneHeader(middleware.AdminAPISecretHeader, adminSecret)
	alone := attacker{
		w: s.w, who: "whoever has the server's secret", calls: s.w.client(strings.TrimPrefix(issuerURL, "https://"), secret),
	}
	beside := attackerOn(s.w.Product.Staff(identity.RoleAdmin), "an admin of a product with the server's secret")
	beside.headers = secret
	counted := func(call string) int { return s.meter.counted("identity_operator_secret_total", "procedure", call) }
	lines := func(call string) int { return s.w.Log.Count("operator_secret_opens_nothing", "call", call) }
	attackSpares(s.w, "the server's secret", []string{s.w.Product.ID, s.admin().Person.ID}, func() {
		for _, call := range s.calls {
			countedBefore, linesBefore := counted(call), lines(call)
			alone.isRefused(call, attackRequest(s.w.T, call, s.names), connect.CodeUnauthenticated, refusal.MissingBearer)
			beside.isRefused(call, attackRequest(s.w.T, call, s.names), connect.CodePermissionDenied, refusal.CallerNotOperator)
			Equal(s.w.T, "how many lines say that the secret came with "+call, lines(call)-linesBefore, 2)
			Equal(s.w.T, "how often the secret was counted with "+call, counted(call)-countedBefore, 2)
		}
	})
}

// noted is how many lines say that the first of the staff made a call.
func (s *attackHost) noted(call string) int {
	s.w.T.Helper()
	return s.w.Database.Kept("audit_events",
		"event_type = 'operator_call' AND actor = '"+s.admin().Person.ID+"' AND details->>'call' = '"+call+"'")
}

// byName has the first of the staff call an hour after they signed in. What reads is served and says in a line who
// read. What changes something asks for two steps, and once they took them it is done, with their name on it.
func (s *attackHost) byName() {
	s.w.T.Helper()
	s.w.Pass(time.Hour)
	s.admin().Renew()
	admin := attackerOn(s.admin(), "one of the host's staff, an hour after they signed in")
	attackSpares(s.w, "one of the host's staff with an old proof", []string{s.w.Product.ID, s.admin().Person.ID}, func() {
		for _, call := range s.calls {
			before, req := s.noted(call), attackRequest(s.w.T, call, s.names)
			if identity.Asks[call].Recent {
				refused := admin.isRefused(call, req, connect.CodeFailedPrecondition, refusal.MoreProofNeeded)
				Equal(s.w.T, "whether the refusal of "+call+" says what is missing", len(refused.Steps()) > 0, true)
				Equal(s.w.T, "how many lines say that "+call+" was made", s.noted(call)-before, 0)
				continue
			}
			_, refused := admin.tries(call, req)
			if refused != nil && slices.Contains(
				[]connect.Code{connect.CodeUnauthenticated, connect.CodePermissionDenied, connect.CodeInternal}, refused.Code) {
				s.w.T.Errorf("%s only reads, and came to %s", call, raceWords(refused))
			}
			Equal(s.w.T, "how many lines say who read with "+call, s.noted(call)-before, 1)
		}
	})

	before := s.noted("AdminCreateProject")
	Do(s.w, s.w.Staffed().AdminCreateProject, &pb.AdminCreateProjectRequest{Name: "Orchard", StorageScopeId: "orchard"})
	Equal(s.w.T, "how many lines say who made a project", s.noted("AdminCreateProject")-before, 1)
}

// last has the only person among the host's staff go: by their own hand and by that of a machine of theirs that has the
// role too, by giving the role up, by taking the account out of use and by deleting it. Nobody could sign in and give
// the role to somebody again, and the secret makes no second first admin. So the last person keeps it, whoever asks.
func (s *attackHost) last() {
	s.w.T.Helper()
	id := s.admin().Person.ID
	upkeep := s.admin().Person.product.nonHuman(s.w.Staffed(), nil, "Upkeep")
	Do(s.w, s.w.Staffed().AdminGrantPlatformAdmin, &pb.AdminGrantPlatformAdminRequest{UserId: upkeep.ID})
	upkeep.SignIn()
	machine := attacker{w: s.w, who: "a machine with the role", calls: upkeep.Client}
	admin := attacker{w: s.w, who: "the last person of the host's staff", calls: s.w.Staffed()}

	const last = connect.CodeFailedPrecondition
	revoke := &pb.AdminRevokePlatformAdminRequest{UserId: id}
	stop := &pb.DeactivateUserRequest{UserId: id, Reason: "They left"}
	admin.isRefused("AdminRevokePlatformAdmin", revoke, last, refusal.PlatformAdminLast)
	machine.isRefused("AdminRevokePlatformAdmin", revoke, last, refusal.PlatformAdminLast)
	admin.isRefused("DeactivateUser", stop, connect.CodePermissionDenied, refusal.AccountIsCaller)
	machine.isRefused("DeactivateUser", stop, last, refusal.PlatformAdminLast)
	machine.isRefused("DeleteUser", &pb.DeleteUserRequest{UserId: id}, last, refusal.PlatformAdminLast)
	admin.isRefused("DeleteMyAccount", &pb.DeleteMyAccountRequest{}, last, refusal.PlatformAdminLast)
	Equal(s.w.T, "whether the last person of the host's staff has the role",
		s.w.Database.Kept("platform_admin_grants", "user_id = '"+id+"'"), 1)
	Equal(s.w.T, "whether their account is there", s.w.Database.Kept("users", "id = '"+id+"'"), 1)
	Equal(s.w.T, "whether they can sign in", s.w.Database.Kept("users", "id = '"+id+"' AND status = 'active'"), 1)
}
