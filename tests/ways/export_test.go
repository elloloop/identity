//go:build e2e

package ways

import (
	"strings"
	"testing"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
)

// TestSomebodysDataHasEverythingOfTheirs has Bob, who is in Acme, open an app of the product, make an app password and
// allow a program. All four are in what he exports, and nothing of Alice's is, who did the same.
func TestSomebodysDataHasEverythingOfTheirs(t *testing.T) {
	t.Parallel()
	const aliceAt, bobAt = "alice@acme.example", "bob@acme.example"
	w := New(t, Set("ways.app_passwords", true), Set("ways.programs.on", true))
	wiki := w.Product.AddApp("Wiki", pb.AppKind_APP_KIND_OIDC)
	messages := w.Product.AddProgramService("Messages")
	mail := attackSignMailService(w.Product, "https://mail.harbour.example")
	alice := w.Person(aliceAt)
	acme := w.Company("Acme", alice, "acme.example")
	acme.Admin().SetRule(func(r *pb.TenantRule) { r.AppPasswordsAllowed = true })
	w.Pass(codeEvery)
	bob := w.Person(bobAt)
	d := bob.SignUp()
	d.Join(acme)

	uses := func(who *Device, address, password, program string) {
		who.Open(wiki)
		who.Recently()
		made := Do(w, who.CreateAppPassword, &pb.CreateAppPasswordRequest{
			Name: password, IdentifierId: who.Has(address).GetId(), Resource: mail.resource,
		})
		w.secret("a password for an app", made.GetPassword())
		w.Product.NewProgram(program, ByItsAddress).Asks(who, messages).Yes()
	}
	uses(acme.Founder, aliceAt, "Alice's telephone", "Planner")
	uses(d, bobAt, "Bob's telephone", "Desk Helper")

	d.Recently()
	export := Do(w, d.ExportMyData, &pb.ExportMyDataRequest{})
	Equal(t, "how many companies are in it", len(export.GetTenants()), 1)
	Equal(t, "the company that is in it", export.GetTenants()[0].GetTenantId(), acme.ID)
	Equal(t, "how many apps are in it", len(export.GetApps()), 1)
	Equal(t, "how many app passwords are in it", len(export.GetAppPasswords()), 1)
	Equal(t, "how many programs are in it", len(export.GetPrograms()), 1)

	all := inWords(export)
	for _, his := range []string{"Wiki", "Bob's telephone", "Desk Helper"} {
		if !strings.Contains(all, his) {
			t.Errorf("Bob's data does not have %q", his)
		}
	}
	for _, hers := range []string{alice.ID, aliceAt, "Alice's telephone", "Planner"} {
		if strings.Contains(all, hers) {
			t.Errorf("Bob's data has %q, which is Alice's", hers)
		}
	}
}
