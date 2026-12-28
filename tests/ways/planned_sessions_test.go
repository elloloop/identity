//go:build e2e

package ways

import (
	"testing"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
)

// TestTheOldWaysAndTheNewOpenTheSameSession has an app written for the older calls and a new app at one account. Each
// sees the other's session in its list, and each renews and signs out its own.
func TestTheOldWaysAndTheNewOpenTheSameSession(t *testing.T) {
	t.Parallel()
	w := New(t, Set("login.require_verified_email", "off"))
	w.secret("the password of "+keptOwn, keptSecret)
	alice := w.Person(keptOwn)
	old, current := alice.Device("Old app"), alice.Device("New app")

	keptHolds(old, Do(w, old.PasswordSignup, &pb.PasswordSignupRequest{Email: keptOwn, Password: keptSecret}))
	current.SignIn(Password{Name: keptOwn, Secret: keptSecret})
	signInListed(old, map[string]*Device{current.Name: current})
	signInListed(current, map[string]*Device{old.Name: old})

	old.Renew()
	current.Renew()
	signInListed(current, map[string]*Device{old.Name: old})

	old.SignOut()
	signInListed(current, map[string]*Device{})
}
